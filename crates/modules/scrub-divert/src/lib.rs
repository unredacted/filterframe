//! Scrubber diversion: the slow tier.
//!
//! Announce the covering prefix to a scrubbing provider, confirm a quorum of
//! their reflectors have it, dwell, then raise a signal route that makes the
//! edge stop advertising that prefix to transit. Traffic is drawn to the
//! scrubber, cleaned, and returned over a tunnel. Reverse exactly on the way
//! back out.
//!
//! Tens of seconds either way, and every cycle is real BGP churn at every
//! transit and reflector involved — which is why this tier is gated behind both
//! a size and a duration threshold, and why its damping is an order of
//! magnitude longer than the fast tier's.
//!
//! The sequence itself lives in [`machine`], as a pure state machine with no
//! I/O, so the safety property can be proved by exhaustive enumeration rather
//! than argued from a running system.

pub mod machine;

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use filterframe_common::bgp::PathKey;
use filterframe_common::config::{ModuleSection, Tier, parse_duration};
use filterframe_common::module::{
    Refusal, ReturnPath, TierModule, TierOutcome, directive, directives, reject_unknown,
};
use filterframe_common::plan::Engagement;
use ipnet::IpNet;

pub use machine::{Action, Event, Machine, State};

const KNOWN: &[&str] = &[
    "divertible-prefix",
    "scrubber-quorum",
    "divert-settle-time",
    "return-settle-time",
    "min-divert-time",
    "return-tunnel",
    "return-probe-target",
    "on-quorum-loss",
];

/// Dwell after a quorum before suppressing transit.
///
/// A quorum establishes that the reflectors took the path. It says nothing
/// about the provider's own propagation, and raising the signal the instant a
/// quorum appears is how a real gap gets created that no adjacency query can
/// see. Prefer too long over too short: too long costs dirty traffic, too short
/// costs a black hole.
const DEFAULT_SETTLE: Duration = Duration::from_secs(20);

/// Dwell after restoring transit before withdrawing from the scrubber.
///
/// Deliberately longer than the engage dwell. An overlap costs a little
/// asymmetric routing; a gap costs an outage.
const DEFAULT_RETURN_SETTLE: Duration = Duration::from_secs(60);

/// Floor on how long a prefix stays diverted once it has been.
///
/// Moving a whole prefix across the Internet twice because a detector blipped
/// is worse for the customer than the attack was.
const DEFAULT_MIN_DIVERT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
struct Divert {
    machine: Machine,
    /// When the current state was entered. Monotonic.
    since: Instant,
    /// When this prefix first became diverted, for `min-divert-time`.
    engaged_since: Option<Instant>,
    demanded: bool,
}

/// The slow tier.
pub struct ScrubDivertModule {
    divertible: Vec<IpNet>,
    quorum_need: u8,
    quorum_of: u8,
    settle: Duration,
    return_settle: Duration,
    min_divert: Duration,
    tunnel: Option<String>,
    probe_target: Option<String>,
    diverts: HashMap<IpNet, Divert>,
    /// Whether the return path is currently usable. Set by the daemon's probe;
    /// `true` until something says otherwise, so a deployment without a probe
    /// configured is not permanently gated.
    return_path_up: bool,
}

impl Default for ScrubDivertModule {
    fn default() -> Self {
        Self {
            divertible: Vec::new(),
            quorum_need: 2,
            quorum_of: 3,
            settle: DEFAULT_SETTLE,
            return_settle: DEFAULT_RETURN_SETTLE,
            min_divert: DEFAULT_MIN_DIVERT,
            tunnel: None,
            probe_target: None,
            diverts: HashMap::new(),
            return_path_up: true,
        }
    }
}

impl ScrubDivertModule {
    pub fn new() -> Self {
        Self::default()
    }

    /// The interface the daemon should probe, if one is configured.
    pub fn return_tunnel(&self) -> Option<&str> {
        self.tunnel.as_deref()
    }

    pub fn return_probe_target(&self) -> Option<&str> {
        self.probe_target.as_deref()
    }

    pub fn quorum(&self) -> (u8, u8) {
        (self.quorum_need, self.quorum_of)
    }

    /// What to write to the journal.
    ///
    /// Only the state per prefix. Timers are deliberately **not** persisted:
    /// restoring a dwell that was half elapsed would shorten the window
    /// protecting against a gap, and restoring accumulated hold credit would
    /// let a crash loop release everything at once. Every clock restarts on
    /// recovery, which biases toward holding — the safe direction.
    pub fn snapshot(&self) -> Vec<(IpNet, State)> {
        let mut v: Vec<_> = self
            .diverts
            .iter()
            .map(|(p, d)| (*p, d.machine.state))
            .collect();
        v.sort_by_key(|(p, _)| p.to_string());
        v
    }

    /// Resume from a journal written before a crash.
    ///
    /// The journal records *intent*, not truth: it says which step was being
    /// attempted, and the world may or may not reflect it. [`Machine::recover`]
    /// therefore picks the state that preserves reachability regardless of what
    /// actually landed, and the reconciler re-asserts from there.
    pub fn restore(&mut self, entries: impl IntoIterator<Item = (IpNet, State)>, now: Instant) {
        for (prefix, journaled) in entries {
            let machine = Machine::recover(journaled);
            tracing::info!(
                %prefix,
                journaled = journaled.as_str(),
                resuming = machine.state.as_str(),
                "resuming a divert interrupted by a restart"
            );
            self.diverts.insert(
                prefix,
                Divert {
                    machine,
                    since: now,
                    // Restarting the floor from now rather than from a
                    // persisted timestamp: a crash loop must not accumulate
                    // credit and then tear everything down together.
                    engaged_since: machine.state.signal_up().then_some(now),
                    demanded: false,
                },
            );
        }
    }

    /// Per-prefix state, for `status`.
    pub fn states_for_status(&self, now: Instant) -> Vec<(IpNet, State, u64)> {
        let mut v: Vec<_> = self
            .diverts
            .iter()
            .map(|(p, d)| {
                (
                    *p,
                    d.machine.state,
                    now.saturating_duration_since(d.since).as_secs(),
                )
            })
            .collect();
        v.sort_by_key(|(p, _, _)| p.to_string());
        v
    }

    /// Report the return path's condition.
    ///
    /// Going down while diverted is the most urgent event in the daemon: clean
    /// traffic is being sent into a tunnel that goes nowhere, which is an
    /// outage for the whole prefix rather than just the victim.
    fn apply_return_path(&mut self, path: ReturnPath, now: Instant) {
        self.return_path_up = path.allows_engage();
        // Only a *confirmed* failure undoes a working diversion. A path we
        // merely cannot read blocks new engagements and nothing more.
        if path.demands_return() {
            for (prefix, d) in self.diverts.iter_mut() {
                if d.machine.state == State::Diverted {
                    tracing::error!(
                        %prefix,
                        "return path is down while diverted; restoring transit immediately"
                    );
                    d.machine.step(Event::ReturnPathDown);
                    d.since = now;
                }
            }
        }
    }

    /// Report the current quorum count for a prefix.
    pub fn set_quorum(&mut self, prefix: IpNet, confirmed: u8, settled_negative: u8, now: Instant) {
        let Some(d) = self.diverts.get_mut(&prefix) else {
            return;
        };
        let event = if confirmed >= self.quorum_need {
            Event::QuorumMet
        } else if self.quorum_of.saturating_sub(settled_negative) < self.quorum_need {
            // Enough peers have settled negative answers that the quorum can no
            // longer be reached even if every outstanding one turns positive.
            // Waiting out the deadline would tell us nothing and delay the alert.
            Event::QuorumImpossible
        } else if d.machine.state == State::Diverted || d.machine.state == State::Settling {
            Event::QuorumLost
        } else {
            return;
        };
        let before = d.machine.state;
        d.machine.step(event);
        if d.machine.state != before {
            d.since = now;
        }
    }

    /// Whether a prefix may be diverted at all.
    fn is_divertible(&self, prefix: IpNet) -> bool {
        self.divertible.contains(&prefix)
    }

    /// Drive dwell timers.
    fn advance_timers(&mut self, now: Instant) {
        for d in self.diverts.values_mut() {
            let dwell = match d.machine.state {
                State::Settling => Some(self.settle),
                State::Restoring => Some(self.return_settle),
                State::Draining => Some(self.return_settle),
                _ => None,
            };
            if let Some(dwell) = dwell
                && now.saturating_duration_since(d.since) >= dwell
            {
                d.machine.step(Event::Settled);
                d.since = now;
            }
        }
    }
}

impl TierModule for ScrubDivertModule {
    fn tier(&self) -> Tier {
        Tier::Divert
    }

    fn set_return_path(&mut self, path: ReturnPath, now: Instant) {
        self.apply_return_path(path, now);
    }

    fn configure(&mut self, section: &ModuleSection) -> Result<(), String> {
        reject_unknown(section, KNOWN)?;

        for (v, line) in directives(section, "divertible-prefix") {
            self.divertible.push(
                v.parse::<IpNet>()
                    .map_err(|e| format!("line {line}: `divertible-prefix`: {e}"))?,
            );
        }

        if let Some(d) = section
            .directives
            .iter()
            .find(|d| d.key == "scrubber-quorum")
        {
            // `scrubber-quorum 2 of 3`
            match d.args.as_slice() {
                [need, of_kw, of] if of_kw == "of" => {
                    self.quorum_need = need
                        .parse()
                        .map_err(|_| format!("line {}: quorum needs a number", d.line))?;
                    self.quorum_of = of
                        .parse()
                        .map_err(|_| format!("line {}: quorum needs a number", d.line))?;
                }
                _ => {
                    return Err(format!(
                        "line {}: `scrubber-quorum` is written `<n> of <m>`, for example `2 of 3`",
                        d.line
                    ));
                }
            }
            if self.quorum_need == 0 {
                return Err(format!(
                    "line {}: a quorum of zero would suppress transit with no evidence at all",
                    d.line
                ));
            }
            if self.quorum_need > self.quorum_of {
                return Err(format!(
                    "line {}: a quorum of {} of {} can never be met",
                    d.line, self.quorum_need, self.quorum_of
                ));
            }
            if self.quorum_of >= 3 && self.quorum_need < 2 {
                return Err(format!(
                    "line {}: with {} reflectors a quorum of one is not a quorum; \
                     a single misbehaving peer would be enough to suppress transit",
                    d.line, self.quorum_of
                ));
            }
        }

        if let Some((v, line)) = directive(section, "divert-settle-time") {
            self.settle =
                parse_duration(v).map_err(|e| format!("line {line}: `divert-settle-time`: {e}"))?;
        }
        if let Some((v, line)) = directive(section, "return-settle-time") {
            self.return_settle =
                parse_duration(v).map_err(|e| format!("line {line}: `return-settle-time`: {e}"))?;
            if self.return_settle <= self.settle {
                return Err(format!(
                    "line {line}: `return-settle-time` must exceed `divert-settle-time`; \
                     an overlap costs asymmetric routing, a gap costs an outage"
                ));
            }
        }
        if let Some((v, line)) = directive(section, "min-divert-time") {
            self.min_divert =
                parse_duration(v).map_err(|e| format!("line {line}: `min-divert-time`: {e}"))?;
        }
        if let Some((v, _)) = directive(section, "return-tunnel") {
            self.tunnel = Some(v.to_string());
        }
        if let Some((v, _)) = directive(section, "return-probe-target") {
            self.probe_target = Some(v.to_string());
        }
        Ok(())
    }

    fn adopt(&mut self, existing: Box<dyn Iterator<Item = PathKey> + '_>, now: Instant) {
        for key in existing {
            if key.tier != Tier::Divert {
                continue;
            }
            // A path found at startup means a previous incarnation had at least
            // announced to the scrubber. Recovery resumes at the earliest state
            // consistent with that, and re-confirms rather than trusting quorum
            // evidence whose sessions are gone.
            self.diverts.entry(key.prefix).or_insert(Divert {
                machine: Machine::recover(State::Diverted),
                since: now,
                engaged_since: Some(now),
                demanded: false,
            });
        }
    }

    fn journal(&self) -> Option<String> {
        let entries: Vec<_> = self
            .snapshot()
            .into_iter()
            .map(|(p, st)| (p.to_string(), st))
            .collect();
        if entries.is_empty() {
            return None;
        }
        serde_json::to_string(&entries).ok()
    }

    fn restore_journal(&mut self, blob: &str, now: Instant) {
        let Ok(entries) = serde_json::from_str::<Vec<(String, State)>>(blob) else {
            tracing::error!(
                "the divert journal is unreadable; resuming from what the speaker holds instead"
            );
            return;
        };
        let parsed: Vec<(IpNet, State)> = entries
            .into_iter()
            .filter_map(|(p, st)| match p.parse::<IpNet>() {
                Ok(net) => Some((net, st)),
                Err(e) => {
                    tracing::warn!(prefix = %p, error = %e, "skipping a malformed journal entry");
                    None
                }
            })
            .collect();
        self.restore(parsed, now);
    }

    fn hold_only(&mut self, now: Instant) -> TierOutcome {
        // Timers keep running: a teardown already under way must finish rather
        // than freeze halfway. What does *not* happen is any new release for
        // lack of demand — nothing here consults `demanded`.
        self.advance_timers(now);

        let mut outcome = TierOutcome::default();
        for (prefix, d) in &self.diverts {
            if d.machine.state.scrubber_up() {
                outcome.effective.insert(PathKey {
                    prefix: *prefix,
                    tier: Tier::Divert,
                });
            }
            if d.machine.state.signal_up() {
                outcome.effective.insert(PathKey {
                    prefix: *prefix,
                    tier: Tier::DivertSignal,
                });
            }
        }
        outcome
    }

    fn refine(&mut self, desired: &[Engagement], now: Instant) -> TierOutcome {
        let mut outcome = TierOutcome::default();

        let wanted: BTreeSet<IpNet> = desired
            .iter()
            .filter(|e| e.tier == Tier::Divert)
            .map(|e| e.prefix)
            .collect();

        for prefix in &wanted {
            if !self.is_divertible(*prefix) {
                // Diverting a prefix the scrubbing contract does not cover
                // leaves it attracting nothing while transit is suppressed —
                // a black hole built by hand.
                outcome.refused.push((
                    PathKey {
                        prefix: *prefix,
                        tier: Tier::Divert,
                    },
                    Refusal::Protected(format!("{prefix} is not a divertible-prefix")),
                ));
                continue;
            }
            if !self.return_path_up {
                // Not a failure: the demand stays, and the divert proceeds once
                // the return path recovers. "We cannot divert" must never mean
                // "we do nothing" — the fast tier picks it up meanwhile.
                outcome.refused.push((
                    PathKey {
                        prefix: *prefix,
                        tier: Tier::Divert,
                    },
                    Refusal::Protected("return path is down".into()),
                ));
                continue;
            }
            let entry = self.diverts.entry(*prefix).or_insert(Divert {
                machine: Machine::new(),
                since: now,
                engaged_since: None,
                demanded: false,
            });
            entry.demanded = true;
            if entry.machine.state == State::Idle {
                entry.machine.step(Event::Demanded);
                entry.since = now;
            } else if matches!(entry.machine.state, State::Restoring | State::Draining) {
                // Re-demanded mid-teardown: re-engage rather than completing
                // the teardown and starting a whole new cycle.
                entry.machine.step(Event::Demanded);
                entry.since = now;
            }
        }

        // Release anything no longer wanted, subject to the floor.
        let to_release: Vec<IpNet> = self
            .diverts
            .iter()
            .filter(|(p, d)| {
                !wanted.contains(*p)
                    && d.demanded
                    && d.engaged_since
                        .is_none_or(|t| now.saturating_duration_since(t) >= self.min_divert)
            })
            .map(|(p, _)| *p)
            .collect();
        for prefix in to_release {
            if let Some(d) = self.diverts.get_mut(&prefix) {
                d.demanded = false;
                d.machine.step(Event::Released);
                d.since = now;
            }
        }

        self.advance_timers(now);

        // Record when a prefix became diverted, for the floor.
        for d in self.diverts.values_mut() {
            if d.machine.state == State::Diverted && d.engaged_since.is_none() {
                d.engaged_since = Some(now);
            }
            if d.machine.state == State::Idle {
                d.engaged_since = None;
            }
        }

        self.diverts.retain(|_, d| d.machine.state != State::Idle);

        for (prefix, d) in &self.diverts {
            if d.machine.state.scrubber_up() {
                outcome.effective.insert(PathKey {
                    prefix: *prefix,
                    tier: Tier::Divert,
                });
            }
            if d.machine.state.signal_up() {
                outcome.effective.insert(PathKey {
                    prefix: *prefix,
                    tier: Tier::DivertSignal,
                });
            }
        }
        outcome.refused.sort_by(|a, b| a.0.cmp(&b.0));
        outcome
    }
}
