//! Prometheus metrics, written to a textfile.
//!
//! No HTTP endpoint. node_exporter's textfile collector already runs on any box
//! that is scraped, and a daemon whose whole safety story rests on needing no
//! privilege should not be opening a listening socket to report on itself.
//!
//! The text is emitted by hand rather than through a metrics crate. There is
//! exactly one writer, and that is what makes the atomic rename meaningful: a
//! scrape either sees the previous complete file or the next one, never a
//! half-written mixture. A global recorder would be a second, push-shaped
//! source of truth for the same file.
//!
//! # Metric names are a contract
//!
//! Once a name has shipped, an operator has built a dashboard and an alert on
//! it. **Append only.** Renaming one silently breaks the alert that was going
//! to page someone, and the failure mode is that nobody is paged — which is
//! indistinguishable from everything being fine.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::atomic;
use crate::reconcile::TickOutcome;

/// How often the textfile is rewritten.
///
/// Matched to a typical scrape interval. Writing per tick would be four times
/// as many fsyncs for data nobody reads in between.
pub const WRITE_INTERVAL: Duration = Duration::from_secs(15);

/// Everything the exporter needs, accumulated across ticks.
///
/// Counters here are monotonic for the life of the process; a restart resets
/// them, which is what `rate()` expects.
#[derive(Debug, Default)]
pub struct Metrics {
    pub polls_ok: u64,
    pub polls_stale: u64,
    pub originated_total: u64,
    pub withdrawn_total: u64,
    pub failed_total: u64,
    pub refused_total: Vec<(String, u64)>,

    pub desired: usize,
    pub mitigations: usize,
    pub unhandled: usize,
    pub dwelling: usize,
    pub engagements: usize,

    /// When the last successful poll completed.
    pub last_fresh: Option<Instant>,
    pub started: Option<Instant>,
    pub observe_mode: bool,
}

impl Metrics {
    pub fn new(observe_mode: bool, now: Instant) -> Self {
        Self {
            observe_mode,
            started: Some(now),
            ..Default::default()
        }
    }

    /// Fold one tick's outcome in.
    pub fn record(&mut self, outcome: &TickOutcome, engagements: usize, now: Instant) {
        if outcome.fresh {
            self.polls_ok += 1;
            self.last_fresh = Some(now);
            self.desired = outcome.desired;
            self.mitigations = outcome.mitigations;
            self.unhandled = outcome.unhandled;
            self.dwelling = outcome.dwelling;
        } else {
            self.polls_stale += 1;
        }
        self.originated_total += outcome.originated as u64;
        self.withdrawn_total += outcome.withdrawn as u64;
        self.failed_total += outcome.failed as u64;
        self.engagements = engagements;

        for (_, label, _) in &outcome.refused {
            match self.refused_total.iter_mut().find(|(l, _)| l == label) {
                Some((_, n)) => *n += 1,
                None => self.refused_total.push(((*label).to_string(), 1)),
            }
        }
    }

    /// Render the exposition format.
    pub fn render(&self, node_id: &str, now: Instant) -> String {
        let mut out = String::with_capacity(2048);
        let node = escape(node_id);

        // The single most important series in the daemon. It is what
        // distinguishes "quiet because nothing is happening" from "quiet
        // because we cannot see anything", and those look identical in every
        // other metric here. Alert on it.
        let stale_secs = match self.last_fresh {
            Some(t) => now.saturating_duration_since(t).as_secs(),
            // Never had a successful poll. Reported as a large number rather
            // than zero, because zero would read as perfectly healthy.
            None => self
                .started
                .map_or(0, |t| now.saturating_duration_since(t).as_secs()),
        };
        metric(
            &mut out,
            "filterframe_policy_stale_seconds",
            "gauge",
            "Seconds since the last successful poll of the policy source.",
            &format!("filterframe_policy_stale_seconds{{node=\"{node}\"}} {stale_secs}"),
        );

        metric(
            &mut out,
            "filterframe_policy_polls_total",
            "counter",
            "Polls of the policy source, by outcome.",
            &format!(
                "filterframe_policy_polls_total{{node=\"{node}\",outcome=\"fresh\"}} {}\n\
                 filterframe_policy_polls_total{{node=\"{node}\",outcome=\"stale\"}} {}",
                self.polls_ok, self.polls_stale
            ),
        );

        metric(
            &mut out,
            "filterframe_engagements",
            "gauge",
            "Paths filterframe currently holds.",
            &format!(
                "filterframe_engagements{{node=\"{node}\"}} {}",
                self.engagements
            ),
        );

        metric(
            &mut out,
            "filterframe_desired_engagements",
            "gauge",
            "Paths the planner asked for on the last fresh poll.",
            &format!(
                "filterframe_desired_engagements{{node=\"{node}\"}} {}",
                self.desired
            ),
        );

        metric(
            &mut out,
            "filterframe_mitigations_seen",
            "gauge",
            "Mitigations returned by the policy source on the last fresh poll.",
            &format!(
                "filterframe_mitigations_seen{{node=\"{node}\"}} {}",
                self.mitigations
            ),
        );

        // Not an error, and deliberately visible: silently dropping these is
        // how an operator discovers months later that half their address space
        // was never protected.
        metric(
            &mut out,
            "filterframe_mitigations_unhandled",
            "gauge",
            "Mitigations decided but not actionable on this node.",
            &format!(
                "filterframe_mitigations_unhandled{{node=\"{node}\"}} {}",
                self.unhandled
            ),
        );

        metric(
            &mut out,
            "filterframe_dwelling",
            "gauge",
            "Engagements no longer demanded but still held while a dwell runs.",
            &format!("filterframe_dwelling{{node=\"{node}\"}} {}", self.dwelling),
        );

        metric(
            &mut out,
            "filterframe_bgp_actions_total",
            "counter",
            "BGP operations attempted, by kind.",
            &format!(
                "filterframe_bgp_actions_total{{node=\"{node}\",action=\"originate\"}} {}\n\
                 filterframe_bgp_actions_total{{node=\"{node}\",action=\"withdraw\"}} {}\n\
                 filterframe_bgp_actions_total{{node=\"{node}\",action=\"failed\"}} {}",
                self.originated_total, self.withdrawn_total, self.failed_total
            ),
        );

        if !self.refused_total.is_empty() {
            let mut lines = String::new();
            for (label, n) in &self.refused_total {
                let _ = writeln!(
                    lines,
                    "filterframe_refused_total{{node=\"{node}\",reason=\"{}\"}} {n}",
                    escape(label)
                );
            }
            metric(
                &mut out,
                "filterframe_refused_total",
                "counter",
                "Engagements a module declined, by reason.",
                lines.trim_end(),
            );
        }

        // Whether this node can announce anything at all. Worth a series
        // because "everything looks calm" and "we are in observe mode" are
        // otherwise the same picture.
        metric(
            &mut out,
            "filterframe_enforcing",
            "gauge",
            "1 when filterframe may announce, 0 in observe mode.",
            &format!(
                "filterframe_enforcing{{node=\"{node}\"}} {}",
                u8::from(!self.observe_mode)
            ),
        );

        let uptime = self
            .started
            .map_or(0, |t| now.saturating_duration_since(t).as_secs());
        metric(
            &mut out,
            "filterframe_uptime_seconds",
            "gauge",
            "Seconds since this process started.",
            &format!("filterframe_uptime_seconds{{node=\"{node}\"}} {uptime}"),
        );

        metric(
            &mut out,
            "filterframe_build_info",
            "gauge",
            "Build identity. Always 1; the version is in the label.",
            &format!(
                "filterframe_build_info{{node=\"{node}\",version=\"{}\"}} 1",
                escape(filterframe_common::VERSION)
            ),
        );

        out
    }

    /// Write the textfile, atomically.
    pub fn write(
        &self,
        path: &Path,
        node_id: &str,
        now: Instant,
    ) -> Result<(), atomic::AtomicError> {
        atomic::write(path, self.render(node_id, now))
    }
}

fn metric(out: &mut String, name: &str, kind: &str, help: &str, body: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    let _ = writeln!(out, "{body}");
}

/// Escape a label value per the exposition format.
///
/// Node identifiers and refusal reasons are operator-supplied, and an
/// unescaped quote would produce a file the scraper rejects wholesale — losing
/// every metric on the node, not just the malformed one.
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(fresh: bool) -> TickOutcome {
        TickOutcome {
            fresh,
            mitigations: 2,
            desired: 2,
            originated: 1,
            withdrawn: 0,
            unhandled: 1,
            refused: vec![],
            dwelling: 0,
            failed: 0,
            stale_reason: None,
            progress: vec![],
        }
    }

    #[test]
    fn the_rendered_text_is_well_formed() {
        let now = Instant::now();
        let m = Metrics::new(true, now);
        let text = m.render("filter1", now);

        for line in text.lines() {
            if line.starts_with('#') {
                assert!(
                    line.starts_with("# HELP ") || line.starts_with("# TYPE "),
                    "bad comment: {line}"
                );
            } else {
                assert!(line.contains(' '), "a sample needs a value: {line}");
            }
        }
    }

    /// Every series must carry HELP and TYPE, or the scraper drops it.
    #[test]
    fn every_series_is_declared() {
        let now = Instant::now();
        let mut m = Metrics::new(false, now);
        m.record(&outcome(true), 3, now);
        let text = m.render("filter1", now);

        let declared: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .map(|l| l.split(' ').next().unwrap())
            .collect();

        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            assert!(declared.contains(&name), "{name} has no TYPE line");
        }
    }

    /// The series operators alert on. Never having polled must not read as
    /// healthy.
    #[test]
    fn staleness_before_any_successful_poll_is_not_zero() {
        let start = Instant::now() - Duration::from_secs(120);
        let m = Metrics::new(true, start);
        let text = m.render("filter1", Instant::now());
        let line = text
            .lines()
            .find(|l| l.starts_with("filterframe_policy_stale_seconds{"))
            .unwrap();
        let value: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
        assert!(value >= 119, "expected roughly 120, got {value}");
    }

    #[test]
    fn a_fresh_poll_resets_staleness() {
        let now = Instant::now();
        let mut m = Metrics::new(true, now);
        m.record(&outcome(true), 1, now);
        let text = m.render("filter1", now);
        assert!(text.contains("filterframe_policy_stale_seconds{node=\"filter1\"} 0"));
    }

    #[test]
    fn stale_polls_are_counted_separately() {
        let now = Instant::now();
        let mut m = Metrics::new(true, now);
        m.record(&outcome(true), 1, now);
        m.record(&outcome(false), 1, now);
        m.record(&outcome(false), 1, now);
        let text = m.render("filter1", now);
        assert!(text.contains("outcome=\"fresh\"} 1"));
        assert!(text.contains("outcome=\"stale\"} 2"));
    }

    #[test]
    fn refusals_are_counted_by_reason() {
        let now = Instant::now();
        let mut m = Metrics::new(true, now);
        let mut o = outcome(true);
        o.refused = vec![
            (
                filterframe_common::bgp::PathKey {
                    prefix: "198.51.100.0/24".parse().unwrap(),
                    tier: filterframe_common::config::Tier::Rtbh,
                },
                "prefix-too-short",
                "too short".into(),
            ),
            (
                filterframe_common::bgp::PathKey {
                    prefix: "198.51.100.1/32".parse().unwrap(),
                    tier: filterframe_common::config::Tier::Rtbh,
                },
                "protected",
                "on the never-blackhole list".into(),
            ),
        ];
        m.record(&o, 0, now);
        let text = m.render("filter1", now);
        assert!(text.contains("reason=\"prefix-too-short\"} 1"));
        assert!(text.contains("reason=\"protected\"} 1"));
    }

    /// Observe mode and "nothing is happening" look identical in every other
    /// series, so it gets one of its own.
    #[test]
    fn observe_mode_is_visible() {
        let now = Instant::now();
        assert!(
            Metrics::new(true, now)
                .render("n", now)
                .contains("filterframe_enforcing{node=\"n\"} 0")
        );
        assert!(
            Metrics::new(false, now)
                .render("n", now)
                .contains("filterframe_enforcing{node=\"n\"} 1")
        );
    }

    /// An unescaped quote in a node id produces a file the scraper rejects
    /// wholesale, losing every metric on the box rather than one.
    #[test]
    fn label_values_are_escaped() {
        let now = Instant::now();
        let text = Metrics::new(true, now).render("we\"ird\\node", now);
        assert!(text.contains(r#"node="we\"ird\\node""#), "{text}");
        // Every quote that is not part of an escape sequence must be paired,
        // or the scraper rejects the whole file.
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let total = line.chars().filter(|c| *c == '"').count();
            let escaped = line.matches("\\\"").count();
            assert_eq!((total - escaped) % 2, 0, "unbalanced quotes: {line}");
        }
    }

    #[test]
    fn counters_accumulate_across_ticks() {
        let now = Instant::now();
        let mut m = Metrics::new(true, now);
        for _ in 0..5 {
            m.record(&outcome(true), 1, now);
        }
        assert!(m.render("n", now).contains("action=\"originate\"} 5"));
    }
}
