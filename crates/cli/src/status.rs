//! `filterframe status` — what is happening, for someone who has four minutes.
//!
//! Two requirements shape this.
//!
//! **It must work with no daemon running.** An operator reaching for `status`
//! is often doing so precisely because they suspect there isn't one. So it
//! reads a snapshot the daemon publishes to its state directory rather than
//! talking to a live process, and it reports the daemon's presence as the
//! three-valued thing it is — never rendering "cannot tell" as either "running"
//! or "stopped".
//!
//! **It must say what needs attention without being read closely.** The
//! ATTENTION block is computed, not left to the reader to spot an `Idle` in a
//! table at three in the morning.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::atomic;
use crate::presence;

/// Name of the snapshot inside the state directory.
pub const SNAPSHOT: &str = "status.json";

/// What the daemon publishes each tick.
///
/// Wall-clock timestamps, unlike everything the daemon decides with: this is
/// for a human reading it later, possibly after a restart, where a monotonic
/// instant would be meaningless.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub node_id: String,
    pub version: String,
    pub mode: String,
    pub bgp_backend: String,
    pub policy_url: String,

    /// Unix seconds of the last successful poll, if there has been one.
    pub last_fresh_unix: Option<u64>,
    pub last_tick_unix: u64,
    pub stale_reason: Option<String>,

    pub mitigations: usize,
    pub unhandled: usize,
    pub engagements: Vec<String>,
    pub dwelling: usize,
    pub refused: Vec<String>,
    /// Where each module's multi-step sequences have got to.
    ///
    /// `#[serde(default)]` so a snapshot written by an older daemon still reads:
    /// `status` is the command an operator reaches for mid-incident, and it
    /// refusing to parse a file half a version out of date would be the worst
    /// possible moment for it.
    #[serde(default)]
    pub progress: Vec<String>,
}

pub fn path(state_dir: impl AsRef<Path>) -> std::path::PathBuf {
    state_dir.as_ref().join(SNAPSHOT)
}

pub fn write(state_dir: impl AsRef<Path>, snap: &Snapshot) -> Result<(), atomic::AtomicError> {
    let body = serde_json::to_vec_pretty(snap).expect("the snapshot always serialises");
    atomic::write(path(state_dir), body)
}

pub fn read(state_dir: impl AsRef<Path>) -> Option<Snapshot> {
    let raw = std::fs::read_to_string(path(state_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ago(then: u64) -> String {
    let now = now_unix();
    if then > now {
        return "in the future (check the clock)".into();
    }
    let secs = now - then;
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m{}s ago", secs / 60, secs % 60),
        _ => format!("{}h{}m ago", secs / 3600, (secs % 3600) / 60),
    }
}

/// Render the human-readable report.
///
/// Greppable, no colour required, and every timer shows both elapsed and
/// remaining where it has one.
pub fn render(state_dir: &Path, snap: Option<&Snapshot>) -> String {
    let mut out = String::new();
    let daemon = presence::check(state_dir);

    let Some(s) = snap else {
        out.push_str(&format!(
            "filterframe {}\n  daemon      {}\n\n\
             No status snapshot in {}.\n\
             Either the daemon has never run with this state directory, or it has \n\
             not completed its first tick.\n",
            filterframe_common::VERSION,
            daemon.describe(),
            state_dir.display()
        ));
        return out;
    };

    out.push_str(&format!(
        "filterframe {} — node {} — mode {} — daemon {}\n",
        s.version,
        s.node_id,
        s.mode.to_uppercase(),
        daemon.describe()
    ));
    out.push_str(&format!("  last tick     {}\n", ago(s.last_tick_unix)));

    out.push_str("\nPOLICY SOURCE\n");
    out.push_str(&format!("  {}\n", s.policy_url));
    match (&s.stale_reason, s.last_fresh_unix) {
        (None, Some(t)) => out.push_str(&format!("  last success  {}   OK\n", ago(t))),
        (Some(why), Some(t)) => {
            out.push_str(&format!("  last success  {}\n", ago(t)));
            out.push_str(&format!("  STALE         {why}\n"));
        }
        (Some(why), None) => out.push_str(&format!("  STALE         {why} (never succeeded)\n")),
        (None, None) => out.push_str("  no poll has completed yet\n"),
    }
    out.push_str(&format!(
        "  mitigations   {} ({} not actionable here)\n",
        s.mitigations, s.unhandled
    ));

    out.push_str("\nENGAGEMENTS\n");
    if s.engagements.is_empty() {
        out.push_str("  (none)\n");
    }
    for e in &s.engagements {
        out.push_str(&format!("  {e}\n"));
    }
    if s.dwelling > 0 {
        out.push_str(&format!(
            "  {} of these are no longer demanded and will release when their dwell ends\n",
            s.dwelling
        ));
    }

    // An announcement says nothing about how far a multi-step sequence has got.
    // A prefix announced to a scrubber but not yet diverted appears in
    // ENGAGEMENTS looking finished, so the sequence has to be spelled out.
    if !s.progress.is_empty() {
        out.push_str("\nSEQUENCES\n");
        for p in &s.progress {
            out.push_str(&format!("  {p}\n"));
        }
    }

    if !s.refused.is_empty() {
        out.push_str("\nREFUSED\n");
        for r in &s.refused {
            out.push_str(&format!("  {r}\n"));
        }
    }

    // Computed, not left for the reader to spot.
    let mut attention: Vec<String> = Vec::new();
    if let Some(why) = &s.stale_reason {
        attention.push(format!(
            "the policy source is stale ({why}); engagements are held and nothing will be released"
        ));
    }
    if !daemon.is_running() {
        attention.push(format!(
            "the daemon is {} — this report is a snapshot, not live",
            daemon.describe()
        ));
    }
    if s.mode == "observe" {
        attention.push(
            "observe mode: decisions are computed and recorded, and nothing is announced".into(),
        );
    }
    if s.unhandled > 0 {
        attention.push(format!(
            "{} mitigation(s) were decided but cannot be acted on by this node",
            s.unhandled
        ));
    }
    // A sequence waiting on a quorum is announcing to a scrubber while transit
    // still carries the prefix. That is not a mitigation, and it does not look
    // like a problem anywhere else in this report.
    let waiting = s
        .progress
        .iter()
        .filter(|p| p.contains("announcing"))
        .count();
    if waiting > 0 {
        attention.push(format!(
            "{waiting} diversion(s) are waiting for a scrubber quorum and are not yet \
             mitigating anything"
        ));
    }
    if !s.refused.is_empty() {
        attention.push(format!(
            "{} engagement(s) were refused by a guard",
            s.refused.len()
        ));
    }

    if !attention.is_empty() {
        out.push_str("\nATTENTION\n");
        for a in attention {
            out.push_str(&format!("  ! {a}\n"));
        }
    }

    out
}

/// Build a snapshot from a tick.
pub fn snapshot_from(
    cfg: &filterframe_common::Config,
    outcome: &crate::reconcile::TickOutcome,
    engagements: &[String],
    last_fresh_unix: Option<u64>,
) -> Snapshot {
    Snapshot {
        node_id: cfg.global.node_id.clone(),
        version: filterframe_common::VERSION.to_string(),
        mode: cfg.global.mode.as_str().to_string(),
        bgp_backend: cfg.bgp.mode.as_str().to_string(),
        policy_url: cfg.policy_source.url.clone(),
        last_fresh_unix,
        last_tick_unix: now_unix(),
        stale_reason: outcome.stale_reason.clone(),
        mitigations: outcome.mitigations,
        unhandled: outcome.unhandled,
        engagements: engagements.to_vec(),
        dwelling: outcome.dwelling,
        refused: outcome
            .refused
            .iter()
            .map(|(k, _, why)| format!("{k}  {why}"))
            .collect(),
        progress: outcome.progress.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ff-status-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn snap() -> Snapshot {
        Snapshot {
            node_id: "filter1".into(),
            version: "0.0.1".into(),
            mode: "observe".into(),
            bgp_backend: "gobgp".into(),
            policy_url: "https://policy.example.net".into(),
            last_fresh_unix: Some(now_unix()),
            last_tick_unix: now_unix(),
            stale_reason: None,
            mitigations: 3,
            unhandled: 0,
            engagements: vec!["rtbh:198.51.100.5/32".into()],
            dwelling: 0,
            refused: vec![],
            progress: vec![],
        }
    }

    /// A diversion that is announcing but not yet diverted must be visible and
    /// must raise attention: transit is still carrying the prefix, so nothing is
    /// being mitigated, and the ENGAGEMENTS list alone makes it look finished.
    #[test]
    fn a_sequence_waiting_on_a_quorum_is_reported_and_flagged() {
        let d = tempdir("progress");
        let mut s = snap();
        s.progress = vec![
            "divert 198.51.100.0/24  announcing for 90s — waiting for 2 of 3 reflectors; \
             transit still carrying"
                .into(),
        ];
        let text = render(&d, Some(&s));
        assert!(text.contains("SEQUENCES"), "{text}");
        assert!(text.contains("announcing for 90s"), "{text}");
        assert!(
            text.contains("waiting for a scrubber quorum"),
            "must reach ATTENTION: {text}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The requirement that shapes the whole command: an operator reaches for
    /// this precisely when they suspect nothing is running.
    #[test]
    fn it_renders_with_no_daemon_and_no_snapshot() {
        let d = tempdir("empty");
        let text = render(&d, None);
        assert!(text.contains("not running"), "{text}");
        assert!(text.contains("No status snapshot"), "{text}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_snapshot_round_trips() {
        let d = tempdir("roundtrip");
        write(&d, &snap()).unwrap();
        let back = read(&d).unwrap();
        assert_eq!(back.node_id, "filter1");
        assert_eq!(back.engagements.len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Staleness is the thing an operator most needs to see, so it must reach
    /// the ATTENTION block rather than sitting in a field.
    #[test]
    fn staleness_reaches_the_attention_block() {
        let d = tempdir("stale");
        let mut s = snap();
        s.stale_reason = Some("unreachable: connection refused".into());
        let text = render(&d, Some(&s));
        let attention = text.split("ATTENTION").nth(1).expect("no ATTENTION block");
        assert!(attention.contains("stale"), "{text}");
        assert!(attention.contains("nothing will be released"), "{text}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Observe mode and "nothing is happening" look the same in every field, so
    /// it has to be called out explicitly.
    #[test]
    fn observe_mode_is_called_out() {
        let d = tempdir("observe");
        let text = render(&d, Some(&snap()));
        assert!(text.contains("observe mode"), "{text}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unhandled_mitigations_reach_attention() {
        let d = tempdir("unhandled");
        let mut s = snap();
        s.unhandled = 2;
        let text = render(&d, Some(&s));
        assert!(text.contains("cannot be acted on"), "{text}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Never render "cannot tell" as either answer.
    #[test]
    fn a_snapshot_without_a_live_daemon_says_so() {
        let d = tempdir("nodaemon");
        let text = render(&d, Some(&snap()));
        assert!(text.contains("not running"), "{text}");
        assert!(
            text.contains("snapshot, not live"),
            "must not imply the numbers are current: {text}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A clock that has gone backwards should read as suspicious rather than as
    /// a nonsense duration.
    #[test]
    fn a_future_timestamp_is_flagged_not_wrapped() {
        assert!(ago(now_unix() + 3600).contains("check the clock"));
    }

    #[test]
    fn durations_read_naturally() {
        assert!(ago(now_unix() - 5).ends_with("s ago"));
        assert!(ago(now_unix() - 300).contains('m'));
        assert!(ago(now_unix() - 7200).contains('h'));
    }
}
