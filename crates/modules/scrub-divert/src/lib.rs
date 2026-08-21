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
    PathEvidence, Refusal, ReturnPath, TierModule, TierOutcome, directive, directives,
    reject_unknown,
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
    ///
    /// Reached from [`TierModule::observe`], which the reconciler drives once
    /// per tick for every divert path it holds. Nothing else calls it: the
    /// module cannot ask the speaker anything itself, by design.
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

    /// Turn advertisement evidence into a quorum verdict.
    ///
    /// This is the only way the sequence learns whether the scrubber took the
    /// path, and therefore the only thing that can move a prefix out of
    /// `Announcing`. Without it the tier announced to the scrubber and waited
    /// there forever: transit kept carrying the prefix and nothing was ever
    /// scrubbed, with no error anywhere to say so.
    fn observe(&mut self, key: &PathKey, evidence: PathEvidence, now: Instant) {
        // Only the scrubber announcement carries quorum meaning. The signal
        // route is a local instruction to our own edge, not something a
        // provider's reflectors have an opinion about.
        if key.tier != Tier::Divert {
            return;
        }
        // No evidence is not negative evidence. Leave the sequence where it is.
        if evidence.is_empty() {
            return;
        }
        self.set_quorum(
            key.prefix,
            evidence.confirmed,
            evidence.settled_negative,
            now,
        );
    }

    fn progress(&self, now: Instant) -> Vec<String> {
        self.states_for_status(now)
            .into_iter()
            .map(|(prefix, state, secs)| {
                let note = match state {
                    // The one an operator must not have to infer: announced to
                    // the scrubber, transit still carrying, waiting on evidence
                    // that may never arrive.
                    State::Announcing => format!(
                        " — waiting for {} of {} reflectors; transit still carrying",
                        self.quorum_need, self.quorum_of
                    ),
                    State::Settling => " — quorum met, dwelling before suppressing transit".into(),
                    State::Diverted => " — transit suppressed, traffic scrubbed".into(),
                    State::Restoring => " — transit restored, dwelling".into(),
                    State::Draining => " — dwelling before withdrawing from the scrubber".into(),
                    State::Idle => String::new(),
                };
                format!("divert {prefix}  {} for {secs}s{note}", state.as_str())
            })
            .collect()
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
        }
        // Checked unconditionally, after both directives have been parsed.
        // Nesting it inside the `return-settle-time` branch meant raising only
        // `divert-settle-time` past the 60s default slipped through, leaving the
        // teardown dwell shorter than the engage dwell.
        if self.return_settle <= self.settle {
            let line = directive(section, "return-settle-time")
                .or_else(|| directive(section, "divert-settle-time"))
                .map_or(section.line, |(_, l)| l);
            return Err(format!(
                "line {line}: `return-settle-time` ({}s) must exceed `divert-settle-time` \
                 ({}s); an overlap costs asymmetric routing, a gap costs an outage",
                self.return_settle.as_secs(),
                self.settle.as_secs()
            ));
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
            // announced to the scrubber. `Announcing` is the earliest state
            // consistent with that, and it is what we resume at: the RIB cannot
            // say whether a quorum was ever reached, and assuming one would put
            // the signal up — suppressing transit for a prefix the scrubber may
            // never have accepted.
            //
            // Any `divert-signal` path a previous run left behind is therefore
            // not claimed here, so the reconciler withdraws it and transit
            // comes back. That is the safe direction: filterframe's own death
            // must degrade toward normal routing.
            self.diverts.entry(key.prefix).or_insert(Divert {
                machine: Machine::at(State::Announcing),
                since: now,
                engaged_since: None,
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
        // lack of demand — this path has no desired set to be absent from, which
        // is the whole point of it taking none.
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
                    Refusal::NotDivertible(prefix.to_string()),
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
                    Refusal::ReturnPathDown,
                ));
                continue;
            }
            let entry = self.diverts.entry(*prefix).or_insert(Divert {
                machine: Machine::new(),
                since: now,
                engaged_since: None,
            });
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
        //
        // Gated on the desired set and the floor, and on nothing else.
        // Reaching `refine` means the view was fresh, so a prefix absent from
        // `wanted` is one the policy engine positively does not want — and that
        // is just as true of a diversion inherited at startup as of one this
        // process engaged.
        //
        // There used to be a `demanded` flag in the way here, which `adopt` and
        // `restore` set false and only the engage path above set true. An
        // inherited diversion therefore never qualified and stood forever, with
        // no `max-lifetime` ceiling in this module to catch it.
        let to_release: Vec<IpNet> = self
            .diverts
            .iter()
            .filter(|(p, d)| {
                !wanted.contains(*p)
                    && d.engaged_since
                        .is_none_or(|t| now.saturating_duration_since(t) >= self.min_divert)
            })
            .map(|(p, _)| *p)
            .collect();
        for prefix in to_release {
            if let Some(d) = self.diverts.get_mut(&prefix) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use filterframe_common::config::RawDirective;
    use std::collections::BTreeSet;

    fn section(pairs: &[(&str, &str)]) -> ModuleSection {
        ModuleSection {
            name: "scrub-divert".into(),
            directives: pairs
                .iter()
                .enumerate()
                .map(|(i, (k, v))| RawDirective {
                    key: (*k).to_string(),
                    args: v.split(' ').map(String::from).collect(),
                    line: i + 1,
                })
                .collect(),
            line: 0,
        }
    }

    fn module(pairs: &[(&str, &str)]) -> ScrubDivertModule {
        let mut m = ScrubDivertModule::new();
        m.configure(&section(pairs))
            .expect("test config must apply");
        m
    }

    /// The default module, with the one prefix these tests divert.
    fn divertible() -> ScrubDivertModule {
        module(&[("divertible-prefix", "198.51.100.0/24")])
    }

    fn want(prefix: &str) -> Vec<Engagement> {
        vec![Engagement {
            tier: Tier::Divert,
            prefix: prefix.parse().unwrap(),
            demands: BTreeSet::from(["m1".to_string()]),
        }]
    }

    fn key(prefix: &str) -> PathKey {
        PathKey {
            prefix: prefix.parse().unwrap(),
            tier: Tier::Divert,
        }
    }

    fn met() -> PathEvidence {
        PathEvidence {
            confirmed: 2,
            settled_negative: 0,
        }
    }

    fn state_of(m: &ScrubDivertModule, now: Instant) -> Option<State> {
        m.states_for_status(now).first().map(|(_, s, _)| *s)
    }

    // -- the confirmation wire ----------------------------------------------

    /// **The sequence must be able to finish.** Nothing used to drive the
    /// quorum, so a demanded prefix announced to the scrubber and then waited in
    /// `Announcing` forever: transit kept carrying it and nothing was scrubbed.
    #[test]
    fn a_confirmed_quorum_carries_the_sequence_through_to_diverted() {
        let t0 = Instant::now();
        let mut m = divertible();

        m.refine(&want("198.51.100.0/24"), t0);
        assert_eq!(state_of(&m, t0), Some(State::Announcing));

        m.observe(&key("198.51.100.0/24"), met(), t0);
        assert_eq!(
            state_of(&m, t0),
            Some(State::Settling),
            "a quorum must start the settle dwell"
        );

        // The dwell is not decoration: the signal must not rise before it ends.
        let mid = t0 + DEFAULT_SETTLE - Duration::from_secs(1);
        let out = m.refine(&want("198.51.100.0/24"), mid);
        assert_eq!(state_of(&m, mid), Some(State::Settling));
        assert!(
            !out.effective.contains(&PathKey {
                prefix: "198.51.100.0/24".parse().unwrap(),
                tier: Tier::DivertSignal,
            }),
            "transit suppressed before the dwell ended"
        );

        let after = t0 + DEFAULT_SETTLE + Duration::from_secs(1);
        let out = m.refine(&want("198.51.100.0/24"), after);
        assert_eq!(state_of(&m, after), Some(State::Diverted));
        assert!(out.effective.contains(&PathKey {
            prefix: "198.51.100.0/24".parse().unwrap(),
            tier: Tier::DivertSignal,
        }));
    }

    /// No evidence is not negative evidence. A speaker that cannot answer must
    /// leave the sequence where it is rather than unwinding it.
    #[test]
    fn absent_evidence_leaves_the_sequence_alone() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.refine(&want("198.51.100.0/24"), t0);

        m.observe(&key("198.51.100.0/24"), PathEvidence::default(), t0);
        assert_eq!(state_of(&m, t0), Some(State::Announcing));
    }

    /// Enough settled negatives that the quorum cannot be reached unwinds at
    /// once rather than burning a deadline. Transit was never touched.
    #[test]
    fn an_unreachable_quorum_unwinds_immediately() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.refine(&want("198.51.100.0/24"), t0);

        m.observe(
            &key("198.51.100.0/24"),
            PathEvidence {
                confirmed: 0,
                settled_negative: 2,
            },
            t0,
        );
        assert_eq!(state_of(&m, t0), Some(State::Idle));
    }

    /// Evidence about the signal route says nothing about the scrubber's
    /// reflectors, and must not be mistaken for it.
    #[test]
    fn signal_route_evidence_is_not_quorum_evidence() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.refine(&want("198.51.100.0/24"), t0);

        m.observe(
            &PathKey {
                prefix: "198.51.100.0/24".parse().unwrap(),
                tier: Tier::DivertSignal,
            },
            met(),
            t0,
        );
        assert_eq!(state_of(&m, t0), Some(State::Announcing));
    }

    // -- inheritance and release --------------------------------------------

    /// A path in the RIB says the scrubber was announced, and nothing more.
    /// Assuming a quorum would suppress transit on no evidence at all.
    #[test]
    fn an_adopted_path_resumes_before_the_signal_not_after_it() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.adopt(Box::new([key("198.51.100.0/24")].into_iter()), t0);

        assert_eq!(state_of(&m, t0), Some(State::Announcing));
        let out = m.hold_only(t0);
        assert!(
            !out.effective.contains(&PathKey {
                prefix: "198.51.100.0/24".parse().unwrap(),
                tier: Tier::DivertSignal,
            }),
            "an inherited path must not put the signal up"
        );
    }

    /// **A diversion nobody wants must end.** The release path used to be gated
    /// on a `demanded` flag that `adopt` and `restore` set false and nothing
    /// ever set true, so an inherited diversion stood forever — and this module
    /// has no `max-lifetime` ceiling to catch it.
    #[test]
    fn an_inherited_diversion_nobody_demands_is_released() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.adopt(Box::new([key("198.51.100.0/24")].into_iter()), t0);
        assert!(state_of(&m, t0).is_some(), "setup failed");

        // A fresh view that demands nothing is a positive answer, not silence.
        for secs in (1..=600).step_by(10) {
            let out = m.refine(&[], t0 + Duration::from_secs(secs));
            if out.effective.is_empty() && state_of(&m, t0).is_none() {
                return;
            }
        }
        panic!(
            "still held after 600s of zero demand: {:?}",
            m.states_for_status(t0 + Duration::from_secs(600))
        );
    }

    /// The stale path is the exception: no demand can be seen, so nothing may be
    /// released for the lack of it.
    #[test]
    fn hold_only_never_releases_an_inherited_diversion() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.adopt(Box::new([key("198.51.100.0/24")].into_iter()), t0);

        for secs in (1..=600).step_by(10) {
            let out = m.hold_only(t0 + Duration::from_secs(secs));
            assert!(!out.effective.is_empty(), "released at {secs}s");
        }
    }

    /// The floor exists so a blipping detector cannot move a whole prefix twice.
    #[test]
    fn a_diversion_inside_the_floor_is_not_released() {
        let t0 = Instant::now();
        let mut m = module(&[
            ("divertible-prefix", "198.51.100.0/24"),
            ("min-divert-time", "10m"),
        ]);
        m.refine(&want("198.51.100.0/24"), t0);
        m.observe(&key("198.51.100.0/24"), met(), t0);
        let up = t0 + DEFAULT_SETTLE + Duration::from_secs(1);
        m.refine(&want("198.51.100.0/24"), up);
        assert_eq!(state_of(&m, up), Some(State::Diverted), "setup failed");

        let early = up + Duration::from_secs(60);
        m.refine(&[], early);
        assert_eq!(
            state_of(&m, early),
            Some(State::Diverted),
            "released inside the min-divert-time floor"
        );
    }

    // -- gating --------------------------------------------------------------

    #[test]
    fn a_prefix_outside_the_contract_is_refused() {
        let mut m = divertible();
        let out = m.refine(&want("203.0.113.0/24"), Instant::now());
        assert!(out.effective.is_empty());
        assert!(matches!(out.refused[0].1, Refusal::NotDivertible(_)));
    }

    #[test]
    fn a_dead_return_path_blocks_engaging() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.set_return_path(ReturnPath::Down, t0);
        let out = m.refine(&want("198.51.100.0/24"), t0);
        assert!(out.effective.is_empty());
        assert!(matches!(out.refused[0].1, Refusal::ReturnPathDown));
    }

    /// `Blocked` blocks a new diversion and undoes nothing: an unreadable sysfs
    /// file is a bad reason to move a customer's prefix across the Internet.
    #[test]
    fn a_blocked_return_path_does_not_undo_a_working_diversion() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.refine(&want("198.51.100.0/24"), t0);
        m.observe(&key("198.51.100.0/24"), met(), t0);
        let up = t0 + DEFAULT_SETTLE + Duration::from_secs(1);
        m.refine(&want("198.51.100.0/24"), up);
        assert_eq!(state_of(&m, up), Some(State::Diverted), "setup failed");

        m.set_return_path(ReturnPath::Blocked, up);
        assert_eq!(state_of(&m, up), Some(State::Diverted));
    }

    // -- configuration -------------------------------------------------------

    /// The ordering rule must hold against the *default* on either side. The
    /// check used to be nested inside the `return-settle-time` branch, so
    /// raising only `divert-settle-time` past the 60s default slipped through
    /// and left the teardown dwell shorter than the engage dwell.
    #[test]
    fn a_settle_time_above_the_default_return_settle_is_refused() {
        let mut m = ScrubDivertModule::new();
        let e = m
            .configure(&section(&[("divert-settle-time", "90s")]))
            .unwrap_err();
        assert!(e.contains("must exceed"), "{e}");
        assert!(e.contains("line 1"), "should cite the line it saw: {e}");
    }

    #[test]
    fn a_return_settle_below_the_engage_dwell_is_refused() {
        let mut m = ScrubDivertModule::new();
        let e = m
            .configure(&section(&[
                ("divert-settle-time", "60s"),
                ("return-settle-time", "30s"),
            ]))
            .unwrap_err();
        assert!(e.contains("must exceed"), "{e}");
    }

    #[test]
    fn the_documented_defaults_satisfy_their_own_ordering_rule() {
        let m = ScrubDivertModule::new();
        assert!(m.return_settle > m.settle);
    }

    #[test]
    fn a_quorum_of_zero_is_refused() {
        let mut m = ScrubDivertModule::new();
        let e = m
            .configure(&section(&[("scrubber-quorum", "0 of 3")]))
            .unwrap_err();
        assert!(e.contains("no evidence at all"), "{e}");
    }

    #[test]
    fn an_unmeetable_quorum_is_refused() {
        let mut m = ScrubDivertModule::new();
        assert!(
            m.configure(&section(&[("scrubber-quorum", "4 of 3")]))
                .is_err()
        );
    }

    #[test]
    fn an_unknown_directive_is_refused_with_its_line() {
        let mut m = ScrubDivertModule::new();
        let e = m.configure(&section(&[("nonsense", "1")])).unwrap_err();
        assert!(e.contains("line 1"), "{e}");
        assert!(e.contains("nonsense"), "{e}");
    }

    // -- reporting -----------------------------------------------------------

    /// A prefix announced to the scrubber but not diverted looks like a finished
    /// engagement from outside the module. It has to say so itself.
    #[test]
    fn progress_names_the_state_and_says_transit_is_still_carrying() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.refine(&want("198.51.100.0/24"), t0);

        let lines = m.progress(t0);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("announcing"), "{:?}", lines[0]);
        assert!(
            lines[0].contains("transit still carrying"),
            "{:?}",
            lines[0]
        );
    }

    #[test]
    fn a_journal_round_trips_through_its_serialised_form() {
        let t0 = Instant::now();
        let mut m = divertible();
        m.refine(&want("198.51.100.0/24"), t0);
        m.observe(&key("198.51.100.0/24"), met(), t0);

        let blob = m.journal().expect("a live sequence must journal");
        let mut fresh = divertible();
        fresh.restore_journal(&blob, t0);
        assert!(
            state_of(&fresh, t0).is_some(),
            "the journal did not restore anything"
        );
    }
}
