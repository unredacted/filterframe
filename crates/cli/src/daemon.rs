//! The daemon loop: signals, reload, and shutdown.
//!
//! filterframe runs in the foreground and never forks. systemd is the process
//! supervisor, and a daemon that daemonises itself only makes that harder.
//!
//! Signals are **polled** rather than handled on a dedicated thread. The same
//! loop owns the reconcile tick, module health, and the metrics writer, and a
//! polled signal set keeps all of that in one place with no shared mutable
//! state between a handler thread and the loop. The cost is up to
//! [`SIGNAL_POLL`] of latency answering a signal, which is not a cost anyone
//! notices; the benefit is that there is exactly one place where the daemon
//! decides to do something.
//!
//! ## Reload
//!
//! SIGHUP re-reads the configuration, refuses it if it changes something that
//! is bound at startup, and writes the outcome to an acknowledgement marker in
//! the state directory. `filterframe reconfigure` sends the signal and polls
//! that marker, so an operator gets an exit code rather than having to read the
//! journal to find out whether their edit took.
//!
//! A refused or malformed reload **never** takes the daemon down. The running
//! configuration stays in force. A daemon that exits because someone mistyped a
//! duration during an incident is worse than one that keeps going with the
//! configuration it already had.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use filterframe_bgp::MockSpeaker;
use filterframe_common::Config;
use filterframe_common::config::{BgpMode, Mode};
use filterframe_common::module::TierModule;
use filterframe_policy::HttpPolicySource;
use filterframe_rtbh::RtbhModule;
use filterframe_scrub_divert::ScrubDivertModule;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
use signal_hook::iterator::Signals;

use crate::atomic;
use crate::logging;
use crate::metrics::Metrics;
use crate::presence;
use crate::probe::ReturnPathProbe;
use crate::reconcile::{Reconciler, tick_log_line};
use crate::status;

/// How often the loop looks for a signal.
///
/// 250ms is comfortably below any human's perception of "did that command do
/// anything", and far below the reconcile tick, so signals are never queued
/// behind real work.
pub const SIGNAL_POLL: Duration = Duration::from_millis(250);

/// Name of the reload acknowledgement marker in the state directory.
pub const RECONFIGURE_MARKER: &str = "last-reconfigure";

/// How long `filterframe reconfigure` waits for the daemon to acknowledge.
///
/// A reload re-reads and validates a file; if it has not finished in five
/// seconds the daemon is wedged, and saying so is more useful than waiting.
pub const RECONFIGURE_TIMEOUT: Duration = Duration::from_secs(5);
const RECONFIGURE_POLL: Duration = Duration::from_millis(100);

/// Why the loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    /// SIGTERM or SIGINT.
    ///
    /// filterframe does **not** withdraw its announcements on the way out. They
    /// are protecting something, and an upgrade restart must not un-blackhole a
    /// host mid-attack. `filterframe drain` is the explicit way to take a node
    /// out of service, and it is never implicit.
    Requested,
}

/// Errors that end a run.
///
/// A `Runtime` variant, mapping to a distinct exit code, lands with the
/// reconcile tick that can produce one. Declaring it before anything returns it
/// would only be a dead-code allow.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// Something was wrong before the loop started. Nothing was announced.
    #[error("startup: {0}")]
    Startup(String),
}

/// Removes the pidfile when the run ends, however it ends.
///
/// A `Drop` guard rather than cleanup at the end of `run`, so that an early
/// return or a panic still leaves the state directory tidy.
struct PidfileGuard {
    state_dir: PathBuf,
}

impl Drop for PidfileGuard {
    fn drop(&mut self) {
        presence::remove_pidfile(&self.state_dir);
    }
}

/// Run the daemon until a signal asks it to stop.
///
/// `config_path` is retained so SIGHUP can re-read the same file rather than
/// whatever the process's working directory now points at.
pub fn run(config: Config, config_path: PathBuf) -> Result<Termination, RunError> {
    let state_dir = config.global.state_dir.clone();

    std::fs::create_dir_all(&state_dir).map_err(|e| {
        RunError::Startup(format!(
            "cannot create state directory {}: {e}",
            state_dir.display()
        ))
    })?;

    // Refuse to start a second daemon over a live one. Two reconcilers
    // converging the same prefixes would fight, and the loser would be
    // whichever wrote last.
    let existing = presence::check(&state_dir);
    if existing.is_running() {
        return Err(RunError::Startup(format!(
            "another filterframe is already {} using {}",
            existing.describe(),
            state_dir.display()
        )));
    }
    if let presence::Presence::Unknown { why } = &existing {
        // Not fatal, but the operator should know we proceeded on an
        // unanswered question rather than a clear one.
        tracing::warn!(
            reason = %why,
            "could not confirm no other daemon is running; starting anyway"
        );
    }

    presence::write_pidfile(&state_dir)
        .map_err(|e| RunError::Startup(format!("cannot write pidfile: {e}")))?;
    let _guard = PidfileGuard {
        state_dir: state_dir.clone(),
    };

    let mut signals = Signals::new([SIGTERM, SIGINT, SIGHUP, SIGUSR1])
        .map_err(|e| RunError::Startup(format!("cannot install signal handlers: {e}")))?;

    let mut current = config;

    tracing::info!(
        node_id = %current.global.node_id,
        mode = current.global.mode.as_str(),
        tick_interval_secs = current.global.tick_interval.as_secs(),
        peers = current.peers.len(),
        "filterframe running"
    );
    if current.global.mode == filterframe_common::config::Mode::Observe {
        tracing::info!(
            "observe mode: decisions will be computed and recorded, and nothing will be announced"
        );
    }

    // One runtime, owned by the loop. The signal poll stays synchronous — it is
    // the one place the daemon decides to act — and each tick is driven to
    // completion inside it. A tick that overruns delays the next one rather
    // than overlapping with it, because two reconcilers converging the same
    // prefixes would fight.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| RunError::Startup(format!("cannot start the async runtime: {e}")))?;

    let token = match &current.policy_source.token_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };

    let policy = HttpPolicySource::new(&current.policy_source, token)
        .map_err(|e| RunError::Startup(e.to_string()))?;

    // The mock is not a stand-in here: in observe mode it *is* the speaker, and
    // running the whole loop against it is the point. Enforce mode needs a real
    // backend, and refusing to start is better than announcing nothing while
    // reporting success.
    if current.global.mode == Mode::Enforce {
        return Err(RunError::Startup(format!(
            "`mode enforce` needs a BGP backend, and `{}` is not built yet in this version. \
             Run in `mode observe` — the full loop runs and every decision is recorded, \
             nothing is announced.",
            current.bgp.mode.as_str()
        )));
    }
    if current.bgp.mode == BgpMode::Gobgp {
        tracing::info!(
            "bgp mode is gobgp, but observe mode announces nothing, so no sidecar is contacted"
        );
    }

    // Modules are constructed from their own sections and validate their own
    // directives, so a typo in a safety guard fails here rather than being
    // silently absent at three in the morning.
    let mut modules: Vec<Box<dyn TierModule>> = Vec::new();
    let mut return_probe: Option<ReturnPathProbe> = None;
    for section in &current.modules {
        match section.name.as_str() {
            "rtbh" => {
                let mut m = RtbhModule::new();
                m.configure(section)
                    .map_err(|e| RunError::Startup(format!("module rtbh: {e}")))?;
                modules.push(Box::new(m));
            }
            "scrub-divert" => {
                let mut m = ScrubDivertModule::new();
                m.configure(section)
                    .map_err(|e| RunError::Startup(format!("module scrub-divert: {e}")))?;
                // The tier is gated on the return path, so the probe is built
                // from the module's own configuration rather than a second
                // place an operator has to keep in step.
                if let Some(iface) = m.return_tunnel() {
                    return_probe = Some(ReturnPathProbe::new(iface));
                } else {
                    tracing::warn!(
                        "scrub-divert has no `return-tunnel`; diversion will not be gated on \
                         the return path, so a dead tunnel will not stop a divert"
                    );
                }
                modules.push(Box::new(m));
            }
            other => {
                return Err(RunError::Startup(format!(
                    "line {}: no module named `{}` is built into this binary",
                    section.line, other
                )));
            }
        }
    }
    // A tier with no module cannot be served, and a rule selecting it would
    // fire into nothing. Better to say so at startup than to look healthy.
    if modules.is_empty() {
        tracing::warn!(
            "no mitigation modules are configured; filterframe will poll and decide, \
             and hold nothing"
        );
    }

    let mut reconciler = Reconciler::new(current.clone(), policy, MockSpeaker::new(), modules);

    // Recovery before convergence. The journal says which way each sequence was
    // going when the last process died — the one thing that cannot be
    // re-derived from the world — and every module must have that back before
    // anything is compared or withdrawn.
    let recovered = crate::journal::read(&state_dir);
    if !recovered.is_empty() {
        tracing::info!(
            modules = recovered.len(),
            "resuming from a journal left by a previous run"
        );
        reconciler.restore_journal(&recovered, std::time::Instant::now());
    }

    let mut next_tick = std::time::Instant::now();
    let mut last_journal: std::collections::BTreeMap<String, String> = recovered;
    let started = std::time::Instant::now();
    let mut metrics = Metrics::new(current.global.mode == Mode::Observe, started);
    let mut next_metrics = started;
    let mut last_fresh_unix: Option<u64> = None;

    loop {
        for signal in signals.pending() {
            match signal {
                SIGTERM | SIGINT => {
                    tracing::info!(
                        "termination requested; announcements are left in place \
                         (use `filterframe drain` to withdraw them)"
                    );
                    // One last write, so a scrape or a `status` after shutdown
                    // reads the final numbers rather than whatever was there a
                    // quarter of a minute ago.
                    if let Some(path) = &current.global.metrics_textfile {
                        let _ =
                            metrics.write(path, &current.global.node_id, std::time::Instant::now());
                    }
                    return Ok(Termination::Requested);
                }
                SIGHUP => {
                    let outcome = reload(&current, &config_path);
                    match outcome {
                        Ok(new) => {
                            logging::apply_config_level(new.global.log_level);
                            tracing::info!(
                                path = %config_path.display(),
                                "configuration reloaded"
                            );
                            current = new.clone();
                            reconciler.reconfigure(new);
                            write_marker(&state_dir, "OK reloaded");
                        }
                        Err(why) => {
                            tracing::warn!(
                                path = %config_path.display(),
                                reason = %why,
                                "configuration NOT reloaded; the running configuration stays in force"
                            );
                            write_marker(&state_dir, &format!("ERR {why}"));
                        }
                    }
                }
                SIGUSR1 => {
                    // Reserved for the circuit-breaker trip once there is
                    // anything to trip. Acknowledged rather than ignored, so an
                    // operator who sends it is not left wondering.
                    tracing::info!("SIGUSR1 received; no action is wired to it yet");
                }
                other => tracing::debug!(signal = other, "ignoring signal"),
            }
        }

        // The return path is checked on its own cadence, not the tick's: a
        // tunnel that dies while diverted is an outage for the whole prefix,
        // and waiting out a tick interval to notice is a second too long.
        let now = std::time::Instant::now();
        if let Some(probe) = &mut return_probe {
            let before = probe.gate().allows_divert();
            let gate = probe.poll(now).clone();
            if before != gate.allows_divert() {
                if gate.allows_divert() {
                    tracing::info!(interface = probe.interface(), "return path is usable again");
                } else {
                    tracing::error!(
                        interface = probe.interface(),
                        state = %gate.describe(),
                        "return path is not usable; diversion is blocked"
                    );
                }
            }
            reconciler.set_return_path(gate.as_return_path(), now);
        }

        if now >= next_tick {
            let outcome = runtime.block_on(reconciler.tick(now));
            if let Some(line) = tick_log_line(&outcome) {
                tracing::info!("{line}");
            }

            let engagements = runtime.block_on(reconciler.engagements());
            metrics.record(&outcome, engagements.len(), now);
            if outcome.fresh {
                last_fresh_unix = Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                );
            }

            // Published every tick so `filterframe status` works with no daemon
            // running — which is exactly when an operator reaches for it.
            let snap = status::snapshot_from(
                reconciler.config(),
                &outcome,
                &engagements
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                last_fresh_unix,
            );
            if let Err(e) = status::write(&state_dir, &snap) {
                tracing::warn!(error = %e, "cannot write the status snapshot");
            }
            // The journal is rewritten only when a module's intent actually
            // changed. At a two-second tick, writing unconditionally would be
            // forty-three thousand fsyncs a day to record nothing.
            let snapshot = reconciler.journal();
            if snapshot != last_journal {
                if let Err(e) = crate::journal::write(&state_dir, snapshot.clone()) {
                    tracing::error!(error = %e, "cannot write the journal; a restart may resume in the wrong direction");
                } else {
                    last_journal = snapshot;
                }
            }

            // Scheduled from the end of the tick, not the start, so a slow tick
            // does not immediately trigger the next one and pile up.
            next_tick = std::time::Instant::now() + reconciler.config().global.tick_interval;
        }

        // Metrics on their own cadence, matched to a scrape interval rather
        // than to the tick: writing four times as often would be four times the
        // fsyncs for data nobody reads in between.
        let now = std::time::Instant::now();
        if now >= next_metrics
            && let Some(path) = &current.global.metrics_textfile
        {
            if let Err(e) = metrics.write(path, &current.global.node_id, now) {
                tracing::warn!(error = %e, "cannot write the metrics textfile");
            }
            next_metrics = now + crate::metrics::WRITE_INTERVAL;
        }

        std::thread::sleep(SIGNAL_POLL);
    }
}

/// Re-read the configuration and decide whether it may be applied live.
///
/// Returns the new configuration, or a sentence explaining the refusal that is
/// fit to put in front of an operator.
fn reload(current: &Config, path: &Path) -> Result<Config, String> {
    let new = Config::from_file(path).map_err(|e| e.to_string())?;
    current.restart_only_delta(&new)?;
    Ok(new)
}

/// Record the outcome of a reload where `filterframe reconfigure` can find it.
fn write_marker(state_dir: &Path, body: &str) {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let contents = format!("{stamp} {body}\n");
    if let Err(e) = atomic::write(state_dir.join(RECONFIGURE_MARKER), contents) {
        tracing::warn!(error = %e, "could not write the reconfigure marker");
    }
}

/// What `filterframe reconfigure` observed.
#[derive(Debug, PartialEq, Eq)]
pub enum ReconfigureOutcome {
    Applied,
    /// The daemon read the file and declined it. The message is the daemon's.
    Refused(String),
    /// No daemon to signal.
    NotRunning,
    /// Signalled, but nothing acknowledged within the timeout.
    TimedOut,
}

/// Signal a running daemon to reload, and wait for it to say what happened.
///
/// The marker is read *before* signalling so that a stale one from a previous
/// reload is not mistaken for this one's answer.
pub fn reconfigure(state_dir: &Path) -> ReconfigureOutcome {
    let marker = state_dir.join(RECONFIGURE_MARKER);
    let before = std::fs::read_to_string(&marker).unwrap_or_default();

    let presence::Presence::Running { pid } = presence::check(state_dir) else {
        return ReconfigureOutcome::NotRunning;
    };

    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) };
        if rc != 0 {
            return ReconfigureOutcome::Refused(format!(
                "could not signal pid {pid}: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    let deadline = std::time::Instant::now() + RECONFIGURE_TIMEOUT;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(RECONFIGURE_POLL);
        let now = std::fs::read_to_string(&marker).unwrap_or_default();
        if now == before || now.trim().is_empty() {
            continue;
        }
        let body = now.split_once(' ').map(|(_, b)| b.trim()).unwrap_or("");
        return match body.strip_prefix("ERR ") {
            Some(why) => ReconfigureOutcome::Refused(why.to_string()),
            None => ReconfigureOutcome::Applied,
        };
    }

    ReconfigureOutcome::TimedOut
}

/// Read a bearer token, refusing one that anyone on the box can read.
///
/// The configuration file is installed 0644 because it is documentation; the
/// token is not, and a token readable by every account is a token that has
/// already leaked. Refused at startup rather than warned about, because a
/// warning in a startup log is a warning nobody reads.
fn read_token(path: &Path) -> Result<String, RunError> {
    let meta = std::fs::metadata(path).map_err(|e| {
        RunError::Startup(format!("cannot read token file {}: {e}", path.display()))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o077;
        if mode != 0 {
            return Err(RunError::Startup(format!(
                "{} is readable by group or others (mode {:o}); \
                 chmod 600 it before starting",
                path.display(),
                meta.permissions().mode() & 0o777
            )));
        }
    }

    let token = std::fs::read_to_string(path).map_err(|e| {
        RunError::Startup(format!("cannot read token file {}: {e}", path.display()))
    })?;
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err(RunError::Startup(format!(
            "{} is empty; the policy engine will reject every request",
            path.display()
        )));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
global
  node-id test1
policy-source
  url https://policy.example.net
bgp
  mode embedded
  local-as 64512
  originate-prefix 198.51.100.0/24
peer t1
  role transit
  address 203.0.113.1
  remote-as 64510
  community blackhole
  allow-tier rtbh
"#;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-daemon-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_hot_reloadable_edit_is_accepted() {
        let d = tempdir("reload-ok");
        let path = d.join("filterframe.conf");
        std::fs::write(&path, MINIMAL).unwrap();
        let current = Config::from_file(&path).unwrap();

        std::fs::write(
            &path,
            MINIMAL.replace("  node-id test1", "  node-id test1\n  log-level debug"),
        )
        .unwrap();

        let new = reload(&current, &path).expect("log-level is hot-reloadable");
        assert_eq!(
            new.global.log_level,
            filterframe_common::config::LogLevel::Debug
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A refused reload must surface the daemon's own explanation, not a
    /// generic "reload failed".
    #[test]
    fn a_restart_only_edit_is_refused_with_the_reason() {
        let d = tempdir("reload-refuse");
        let path = d.join("filterframe.conf");
        std::fs::write(&path, MINIMAL).unwrap();
        let current = Config::from_file(&path).unwrap();

        std::fs::write(
            &path,
            MINIMAL.replace("  local-as 64512", "  local-as 64513"),
        )
        .unwrap();

        let why = reload(&current, &path).unwrap_err();
        assert!(why.contains("bgp"), "{why}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The property that matters most about reload: a broken file must not be
    /// able to take a running daemon down.
    #[test]
    fn a_malformed_file_is_refused_and_cites_its_line() {
        let d = tempdir("reload-broken");
        let path = d.join("filterframe.conf");
        std::fs::write(&path, MINIMAL).unwrap();
        let current = Config::from_file(&path).unwrap();

        std::fs::write(&path, "global\n  nonsense yes\n").unwrap();

        let why = reload(&current, &path).unwrap_err();
        assert!(why.contains("line 2"), "should cite the line: {why}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reconfigure_reports_not_running_when_there_is_no_daemon() {
        let d = tempdir("reconf-none");
        assert_eq!(reconfigure(&d), ReconfigureOutcome::NotRunning);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_marker_records_both_outcomes_distinguishably() {
        let d = tempdir("marker");
        write_marker(&d, "OK reloaded");
        let ok = std::fs::read_to_string(d.join(RECONFIGURE_MARKER)).unwrap();
        assert!(ok.contains("OK"));

        write_marker(&d, "ERR line 4: unknown directive");
        let err = std::fs::read_to_string(d.join(RECONFIGURE_MARKER)).unwrap();
        assert!(err.contains("ERR"));
        assert!(err.contains("line 4"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
