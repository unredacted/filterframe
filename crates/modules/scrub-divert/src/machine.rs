//! The divert sequence, as a pure state machine.
//!
//! No async, no I/O, no clock. `step(state, event) -> (state, actions)` and
//! nothing else. That is deliberate and it is the whole testing strategy: the
//! safety property can be checked by **exhaustively enumerating every reachable
//! state against every event**, including a crash at each point, which is a far
//! stronger argument than sampling a live system could ever give.
//!
//! # The invariant
//!
//! ```text
//!     signal_up  ⟹  scrubber_up
//! ```
//!
//! filterframe never withdraws the protected prefix — it does not announce it.
//! The edge announces it unconditionally, and filterframe announces a *signal*
//! route whose presence makes the edge's export policy stop advertising the
//! prefix to transit. So:
//!
//! - `signal_up` means transit is **not** carrying the prefix.
//! - `scrubber_up` means the scrubbing provider is.
//!
//! If the signal is up and the scrubber is not, the prefix is announced by
//! nobody and the network is dark. Every state below satisfies the implication,
//! and [`Machine::invariant_holds`] is asserted after every transition in the
//! test suite.
//!
//! Announced to *both* is always safe: traffic splits, some of it is scrubbed,
//! none of it is lost. Every failure path therefore stalls in that direction by
//! construction rather than by care.
//!
//! # Why the order is what it is
//!
//! Engage: scrubber first, confirm a quorum, dwell, then signal. Transit is
//! untouched until the scrubbing path is established, so an abort at any point
//! before the signal costs nothing.
//!
//! Disengage: restore transit first, dwell, then withdraw from the scrubber.
//! Reachability before cleanliness. A stall here leaves the prefix announced
//! twice, which is untidy and safe.

use serde::{Deserialize, Serialize};

/// Where one prefix is in the sequence.
///
/// Serialised into the journal, so the names are a persisted format: renaming a
/// variant breaks recovery for a daemon that crashed under the old build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Nothing announced. Transit is carrying the prefix.
    Idle,
    /// Announcing to the scrubber, waiting for a quorum of reflectors.
    ///
    /// Transit is untouched, so aborting from here is free.
    Announcing,
    /// Quorum reached; dwelling before signalling the edge.
    ///
    /// The dwell is not decoration. A quorum says the reflectors accepted the
    /// path; it says nothing about the provider's own propagation, and
    /// signalling the instant a quorum appears is how a real gap gets created
    /// that no adjacency query can see.
    Settling,
    /// Signal up, transit suppressed, traffic scrubbed. The working state.
    Diverted,
    /// Tearing down: the signal has been withdrawn, transit is being restored.
    Restoring,
    /// Transit restored; dwelling before withdrawing from the scrubber.
    ///
    /// Longer than the engage dwell on purpose. An overlap costs a little
    /// asymmetric routing; a gap costs an outage.
    Draining,
}

impl State {
    /// Whether filterframe is announcing to the scrubbing provider.
    pub fn scrubber_up(self) -> bool {
        matches!(
            self,
            Self::Announcing | Self::Settling | Self::Diverted | Self::Restoring | Self::Draining
        )
    }

    /// Whether the divert signal is up — which means transit is **not**
    /// carrying the prefix.
    pub fn signal_up(self) -> bool {
        matches!(self, Self::Diverted)
    }

    /// Whether transit is carrying the prefix.
    pub fn transit_up(self) -> bool {
        !self.signal_up()
    }

    /// Whether this is a resting state rather than a transition.
    ///
    /// Used by recovery: a daemon that died mid-transition resumes, and one
    /// that died at rest simply continues.
    pub fn is_settled(self) -> bool {
        matches!(self, Self::Idle | Self::Diverted)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Announcing => "announcing",
            Self::Settling => "settling",
            Self::Diverted => "diverted",
            Self::Restoring => "restoring",
            Self::Draining => "draining",
        }
    }
}

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    /// The policy engine wants this prefix diverted.
    Demanded,
    /// It no longer does, and the module's damping has already agreed.
    Released,
    /// Enough scrubber reflectors confirm the announcement.
    QuorumMet,
    /// Not enough do, and waiting cannot change that — the remaining peers
    /// have settled answers.
    QuorumImpossible,
    /// A quorum that had been met no longer is.
    QuorumLost,
    /// The current dwell has elapsed.
    Settled,
    /// The return path is not usable.
    ///
    /// While diverted this is the most urgent condition in the daemon: clean
    /// traffic is being sent into a tunnel that goes nowhere, which is a hard
    /// outage for the whole prefix rather than just the victim.
    ReturnPathDown,
}

/// Something to do to the world.
///
/// Emitted, never performed. The caller executes them and reports back through
/// the next event, which is what keeps this function pure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Start announcing the covering prefix to the scrubbing provider.
    AnnounceScrubber,
    /// Stop announcing to the scrubbing provider.
    WithdrawScrubber,
    /// Raise the divert signal, which suppresses the prefix toward transit.
    RaiseSignal,
    /// Drop the divert signal, which restores the prefix toward transit.
    DropSignal,
    /// Begin the engage dwell.
    StartSettleTimer,
    /// Begin the teardown dwell.
    StartDrainTimer,
}

/// One prefix's position in the sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub state: State,
}

impl Default for Machine {
    fn default() -> Self {
        Self { state: State::Idle }
    }
}

impl Machine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn at(state: State) -> Self {
        Self { state }
    }

    /// The safety property, checkable at any moment.
    ///
    /// If the signal is up, the scrubber must be too — otherwise the prefix is
    /// announced by nobody.
    ///
    /// **What this does and does not prove.** [`State::scrubber_up`] means "we
    /// are announcing to the scrubber", not "the scrubber accepted it", so this
    /// predicate rules out the structural version of the outage and not the
    /// operational one. The operational half is carried by the transitions
    /// instead: the signal is raised only from `Settling`, which is reachable
    /// only through `QuorumMet` plus a settle dwell. Any arm that reaches
    /// `Diverted` by another route would satisfy `invariant_holds` and still be
    /// a bug, which is why re-demand mid-teardown resumes at `Announcing`.
    pub fn invariant_holds(&self) -> bool {
        !self.state.signal_up() || self.state.scrubber_up()
    }

    /// Apply an event.
    ///
    /// Every arm is written so that the resulting state satisfies the
    /// invariant. There is no arm that raises the signal without the scrubber
    /// already announced and confirmed, and none that withdraws the scrubber
    /// while the signal is up.
    pub fn step(&mut self, event: Event) -> Vec<Action> {
        use Action::*;
        use Event::*;
        use State::*;

        let (next, actions) = match (self.state, event) {
            // -- engaging ----------------------------------------------------
            (Idle, Demanded) => (Announcing, vec![AnnounceScrubber]),
            (Announcing, QuorumMet) => (Settling, vec![StartSettleTimer]),
            (Settling, Settled) => (Diverted, vec![RaiseSignal]),

            // A quorum that cannot be reached is not worth waiting out. Transit
            // was never touched, so unwinding costs nothing.
            (Announcing, QuorumImpossible) => (Idle, vec![WithdrawScrubber]),

            // Losing the quorum before the signal goes up is the same story.
            (Announcing | Settling, QuorumLost) => (Idle, vec![WithdrawScrubber]),

            // Released before the signal: abort cleanly.
            (Announcing | Settling, Released) => (Idle, vec![WithdrawScrubber]),

            // -- the working state -------------------------------------------
            //
            // Losing the quorum *while diverted* is the dangerous one: transit
            // is already suppressed. Reachability beats cleanliness, so the
            // signal comes down immediately and traffic returns dirty rather
            // than not at all.
            (Diverted, QuorumLost) => (Restoring, vec![DropSignal, StartDrainTimer]),

            // The return path being dead while diverted is an outage for the
            // whole prefix, not just the victim. Same response, same urgency.
            (Diverted, ReturnPathDown) => (Restoring, vec![DropSignal, StartDrainTimer]),

            (Diverted, Released) => (Restoring, vec![DropSignal, StartDrainTimer]),

            // -- tearing down ------------------------------------------------
            (Restoring, Settled) => (Draining, vec![]),
            (Draining, Settled) => (Idle, vec![WithdrawScrubber]),

            // Re-demanded mid-teardown. The scrubber announcement is still up,
            // so there is no need to withdraw it and start a whole new cycle —
            // but the signal must **not** go straight back up. We are in a
            // teardown because the quorum was lost or the return path failed,
            // and neither of those is undone by the demand returning. Resuming
            // at `Announcing` keeps the scrubber path and re-runs the
            // confirmation and the settle dwell before transit is suppressed
            // again.
            //
            // 2026-08: raising the signal directly from here re-suppressed
            // transit with a quorum that was known to be lost, which is the
            // prefix-announced-by-nobody outage this module exists to prevent.
            (Restoring | Draining, Demanded) => (Announcing, vec![AnnounceScrubber]),

            // -- everything else ---------------------------------------------
            //
            // No-ops rather than errors. Events arrive from timers and from a
            // polling loop, so a duplicate or a late one is normal; treating it
            // as a fault would make ordinary operation look like a bug.
            _ => (self.state, vec![]),
        };

        self.state = next;
        debug_assert!(
            self.invariant_holds(),
            "transition {:?} + {event:?} -> {next:?} broke the invariant",
            self.state
        );
        actions
    }

    /// Where to resume after a crash.
    ///
    /// The journal records intent, not truth: it says which step was being
    /// attempted, and the world may or may not reflect it. Resuming therefore
    /// picks the state that preserves reachability regardless of what actually
    /// landed.
    ///
    /// A transition state resumes as though the step had **not** completed,
    /// because re-doing an idempotent announce is free and skipping one is not.
    /// `Diverted` is treated the same way: see the arm below for why a
    /// journaled diversion is re-confirmed rather than trusted.
    pub fn recover(journaled: State) -> Self {
        let state = match journaled {
            // Mid-engage: transit was never suppressed, so unwinding to Idle is
            // safe and the next tick will re-engage if the demand is still
            // there. Cheaper than resuming a sequence whose quorum evidence is
            // now stale — and quorum evidence *is* stale after a restart,
            // because the sessions that gave it are gone.
            State::Announcing | State::Settling => State::Announcing,

            // Mid-teardown: the signal may or may not be down. Resuming at
            // Restoring re-drops it, which is idempotent, and re-runs the dwell
            // before the scrubber withdrawal. Never resume at Draining: that
            // would shorten the dwell protecting the gap.
            State::Restoring | State::Draining => State::Restoring,

            State::Idle => State::Idle,

            // **Not** resumed as itself. A journaled `Diverted` says the signal
            // was up when the journal was last written; it does not say the
            // scrubber still has the path, and the quorum evidence that
            // justified raising the signal died with the sessions that gave it.
            // Resuming at `Announcing` re-asserts the scrubber, lets the signal
            // route be withdrawn (which restores transit — the safe direction),
            // and re-confirms before suppressing transit again.
            //
            // This is also what makes the journal's write ordering non
            // load-bearing: an entry that over-states progress and one that
            // under-states it now resolve the same way.
            State::Diverted => State::Announcing,
        };
        Self { state }
    }

    /// Actions to re-assert on resume, so the world matches the recovered
    /// state whatever the crash left behind.
    pub fn resume_actions(&self) -> Vec<Action> {
        match self.state {
            State::Idle => vec![Action::WithdrawScrubber, Action::DropSignal],
            State::Announcing => vec![Action::AnnounceScrubber],
            State::Settling => vec![Action::AnnounceScrubber, Action::StartSettleTimer],
            State::Diverted => vec![Action::AnnounceScrubber, Action::RaiseSignal],
            State::Restoring => vec![
                Action::AnnounceScrubber,
                Action::DropSignal,
                Action::StartDrainTimer,
            ],
            State::Draining => vec![Action::AnnounceScrubber, Action::DropSignal],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STATES: &[State] = &[
        State::Idle,
        State::Announcing,
        State::Settling,
        State::Diverted,
        State::Restoring,
        State::Draining,
    ];

    const ALL_EVENTS: &[Event] = &[
        Event::Demanded,
        Event::Released,
        Event::QuorumMet,
        Event::QuorumImpossible,
        Event::QuorumLost,
        Event::Settled,
        Event::ReturnPathDown,
    ];

    // -- the safety property, exhaustively -----------------------------------

    /// Every state satisfies the invariant on its own.
    #[test]
    fn every_state_is_safe_at_rest() {
        for &s in ALL_STATES {
            assert!(
                Machine::at(s).invariant_holds(),
                "{s:?} is announced by nobody"
            );
        }
    }

    /// **The exhaustive proof.** Every state crossed with every event, and the
    /// resulting state must still satisfy the invariant. The graph is small
    /// enough to enumerate completely, which is a stronger argument than any
    /// amount of sampling.
    #[test]
    fn no_single_transition_can_break_the_invariant() {
        for &s in ALL_STATES {
            for &e in ALL_EVENTS {
                let mut m = Machine::at(s);
                m.step(e);
                assert!(
                    m.invariant_holds(),
                    "{s:?} + {e:?} -> {:?}: prefix announced by nobody",
                    m.state
                );
            }
        }
    }

    /// Depth-first over every reachable sequence up to a bound, asserting the
    /// invariant after every step. Catches anything a single transition would
    /// miss.
    #[test]
    fn no_reachable_sequence_can_break_the_invariant() {
        fn walk(m: Machine, depth: usize, trail: &mut Vec<Event>) {
            if depth == 0 {
                return;
            }
            for &e in ALL_EVENTS {
                let mut next = m;
                next.step(e);
                trail.push(e);
                assert!(
                    next.invariant_holds(),
                    "sequence {trail:?} reached {:?}, announced by nobody",
                    next.state
                );
                walk(next, depth - 1, trail);
                trail.pop();
            }
        }
        walk(Machine::new(), 6, &mut Vec::new());
    }

    /// A crash at any point, at any depth, must recover into a safe state —
    /// and the actions it re-asserts must themselves be safe.
    #[test]
    fn a_crash_at_any_state_recovers_safely() {
        for &s in ALL_STATES {
            let recovered = Machine::recover(s);
            assert!(
                recovered.invariant_holds(),
                "recovering from {s:?} landed in {:?}, announced by nobody",
                recovered.state
            );

            // Whatever the crash left behind, the resume actions must never
            // raise the signal without also asserting the scrubber.
            let actions = recovered.resume_actions();
            if actions.contains(&Action::RaiseSignal) {
                assert!(
                    actions.contains(&Action::AnnounceScrubber),
                    "recovering from {s:?} would raise the signal without the scrubber"
                );
            }
        }
    }

    /// Crash injection: at every point in a sequence, drop to the journaled
    /// state and continue. The invariant must hold throughout.
    #[test]
    fn crash_injection_at_every_step_stays_safe() {
        let sequences: &[&[Event]] = &[
            &[Event::Demanded, Event::QuorumMet, Event::Settled],
            &[
                Event::Demanded,
                Event::QuorumMet,
                Event::Settled,
                Event::Released,
                Event::Settled,
                Event::Settled,
            ],
            &[Event::Demanded, Event::QuorumImpossible, Event::Demanded],
            &[
                Event::Demanded,
                Event::QuorumMet,
                Event::Settled,
                Event::QuorumLost,
            ],
            &[
                Event::Demanded,
                Event::QuorumMet,
                Event::Settled,
                Event::ReturnPathDown,
                Event::Demanded,
            ],
        ];

        for seq in sequences {
            for crash_at in 0..=seq.len() {
                let mut m = Machine::new();
                for (i, &e) in seq.iter().enumerate() {
                    if i == crash_at {
                        m = Machine::recover(m.state);
                        assert!(m.invariant_holds(), "unsafe immediately after recovery");
                    }
                    m.step(e);
                    assert!(
                        m.invariant_holds(),
                        "{seq:?} crashing at {crash_at} reached {:?}, announced by nobody",
                        m.state
                    );
                }
            }
        }
    }

    // -- ordering ------------------------------------------------------------

    /// The engage order: transit is never suppressed before the scrubber is
    /// confirmed.
    #[test]
    fn the_signal_never_rises_before_a_quorum() {
        let mut m = Machine::new();
        assert_eq!(m.step(Event::Demanded), vec![Action::AnnounceScrubber]);
        assert!(m.state.transit_up(), "transit must still be carrying it");

        // Settling without a quorum must do nothing.
        assert!(m.step(Event::Settled).is_empty());
        assert!(m.state.transit_up());

        m.step(Event::QuorumMet);
        assert!(
            m.state.transit_up(),
            "a quorum alone must not suppress transit"
        );

        let actions = m.step(Event::Settled);
        assert_eq!(actions, vec![Action::RaiseSignal]);
        assert_eq!(m.state, State::Diverted);
    }

    /// The teardown order: transit is restored before the scrubber is dropped.
    #[test]
    fn transit_is_restored_before_the_scrubber_is_withdrawn() {
        let mut m = Machine::at(State::Diverted);

        let actions = m.step(Event::Released);
        assert!(actions.contains(&Action::DropSignal));
        assert!(
            !actions.contains(&Action::WithdrawScrubber),
            "the scrubber must not be dropped in the same step as the signal"
        );
        assert!(m.state.transit_up(), "transit restored first");
        assert!(m.state.scrubber_up(), "and the scrubber still carries it");

        m.step(Event::Settled); // Restoring -> Draining
        assert!(m.state.scrubber_up(), "the dwell must keep the scrubber up");

        let actions = m.step(Event::Settled); // Draining -> Idle
        assert_eq!(actions, vec![Action::WithdrawScrubber]);
        assert_eq!(m.state, State::Idle);
    }

    /// Aborting before the signal is free, and must leave nothing behind.
    #[test]
    fn an_impossible_quorum_unwinds_without_touching_transit() {
        let mut m = Machine::new();
        m.step(Event::Demanded);
        let actions = m.step(Event::QuorumImpossible);
        assert_eq!(actions, vec![Action::WithdrawScrubber]);
        assert_eq!(m.state, State::Idle);
    }

    /// The dangerous case: quorum lost while transit is already suppressed.
    /// Traffic must come back dirty rather than not at all.
    #[test]
    fn losing_quorum_while_diverted_restores_transit_immediately() {
        let mut m = Machine::at(State::Diverted);
        let actions = m.step(Event::QuorumLost);
        assert!(actions.contains(&Action::DropSignal));
        assert!(m.state.transit_up());
    }

    /// A dead return path while diverted is an outage for the whole prefix.
    #[test]
    fn a_dead_return_path_while_diverted_restores_transit_immediately() {
        let mut m = Machine::at(State::Diverted);
        let actions = m.step(Event::ReturnPathDown);
        assert!(actions.contains(&Action::DropSignal));
        assert!(m.state.transit_up());
    }

    /// A return path that is down while *not* diverted is not an emergency —
    /// it only blocks engaging, which the module handles as a gate.
    #[test]
    fn a_dead_return_path_while_idle_changes_nothing() {
        let mut m = Machine::new();
        assert!(m.step(Event::ReturnPathDown).is_empty());
        assert_eq!(m.state, State::Idle);
    }

    /// Re-demanded mid-teardown should keep the scrubber path rather than
    /// completing the teardown and starting a whole new cycle — but it must not
    /// put the signal straight back up, because whatever drove the teardown
    /// (lost quorum, dead return path) is not undone by the demand returning.
    #[test]
    fn a_demand_during_teardown_re_engages_without_a_full_cycle() {
        let mut m = Machine::at(State::Diverted);
        m.step(Event::Released);
        assert_eq!(m.state, State::Restoring);

        let actions = m.step(Event::Demanded);
        assert_eq!(actions, vec![Action::AnnounceScrubber]);
        assert_eq!(m.state, State::Announcing, "the scrubber path is kept");
        assert!(
            m.state.transit_up(),
            "transit must not be re-suppressed yet"
        );
    }

    /// The property the exhaustive invariant check cannot see: the signal rises
    /// only out of `Settling`, which is reachable only via `QuorumMet` and a
    /// settle dwell. Any other arm producing `RaiseSignal` would suppress
    /// transit on evidence nobody gathered.
    #[test]
    fn the_signal_only_ever_rises_out_of_settling() {
        for &s in ALL_STATES {
            for &e in ALL_EVENTS {
                let mut m = Machine::at(s);
                if m.step(e).contains(&Action::RaiseSignal) {
                    assert_eq!(
                        (s, e),
                        (State::Settling, Event::Settled),
                        "{s:?} + {e:?} raised the signal without a confirmed quorum \
                         and a settle dwell"
                    );
                }
            }
        }
    }

    /// A teardown driven by a lost quorum must not be undone by the demand
    /// coming back: the quorum is still lost.
    #[test]
    fn a_lost_quorum_is_not_forgiven_by_a_returning_demand() {
        let mut m = Machine::at(State::Diverted);
        m.step(Event::QuorumLost);
        assert_eq!(m.state, State::Restoring);

        m.step(Event::Demanded);
        assert!(
            m.state.transit_up(),
            "transit was re-suppressed with the quorum still lost"
        );

        // It takes a fresh quorum and a fresh dwell to get back.
        m.step(Event::QuorumMet);
        assert_eq!(m.state, State::Settling);
        assert_eq!(m.step(Event::Settled), vec![Action::RaiseSignal]);
        assert_eq!(m.state, State::Diverted);
    }

    // -- recovery ------------------------------------------------------------

    /// Quorum evidence does not survive a restart: the sessions that gave it
    /// are gone. Resuming mid-engage therefore restarts the confirmation rather
    /// than trusting a stale quorum.
    #[test]
    fn resuming_mid_engage_re_confirms_rather_than_trusting_old_evidence() {
        assert_eq!(Machine::recover(State::Settling).state, State::Announcing);
        assert_eq!(Machine::recover(State::Announcing).state, State::Announcing);
    }

    /// Never resume at Draining: that would shorten the dwell that protects
    /// against a gap between transit converging and the scrubber going away.
    #[test]
    fn resuming_mid_teardown_restarts_the_dwell() {
        assert_eq!(Machine::recover(State::Draining).state, State::Restoring);
        assert_eq!(Machine::recover(State::Restoring).state, State::Restoring);
    }

    #[test]
    fn idle_resumes_as_itself() {
        assert_eq!(Machine::recover(State::Idle).state, State::Idle);
    }

    /// A journaled `Diverted` is re-confirmed, not trusted. The quorum evidence
    /// that justified suppressing transit died with the sessions that gave it,
    /// and the journal cannot say whether the signal route is still standing.
    #[test]
    fn a_journaled_diversion_re_confirms_before_suppressing_transit_again() {
        let m = Machine::recover(State::Diverted);
        assert_eq!(m.state, State::Announcing);
        assert!(m.state.transit_up(), "transit must be allowed back first");

        let a = m.resume_actions();
        assert!(
            a.contains(&Action::AnnounceScrubber),
            "the scrubber path must be re-asserted"
        );
        assert!(
            !a.contains(&Action::RaiseSignal),
            "the signal must not go back up on a journal entry alone"
        );
    }

    /// No recovered state may re-raise the signal, whatever the journal said.
    #[test]
    fn no_recovery_path_raises_the_signal() {
        for &s in ALL_STATES {
            let a = Machine::recover(s).resume_actions();
            assert!(
                !a.contains(&Action::RaiseSignal),
                "recovering from {s:?} would suppress transit without re-confirming"
            );
        }
    }

    /// Duplicate and late events are normal in a polling loop and must not be
    /// treated as faults.
    #[test]
    fn repeated_events_are_idempotent() {
        let mut m = Machine::new();
        m.step(Event::Demanded);
        let first = m.state;
        assert!(m.step(Event::Demanded).is_empty());
        assert_eq!(m.state, first);
    }

    #[test]
    fn state_names_are_stable_and_distinct() {
        let names: std::collections::BTreeSet<_> = ALL_STATES.iter().map(|s| s.as_str()).collect();
        assert_eq!(names.len(), ALL_STATES.len());
    }

    /// The journal format is a persisted contract: a daemon that crashed under
    /// one build must be readable by the next.
    #[test]
    fn states_round_trip_through_their_serialised_form() {
        for &s in ALL_STATES {
            let json = serde_json::to_string(&s).unwrap();
            let back: State = serde_json::from_str(&json).unwrap();
            assert_eq!(s, back, "{json} did not round trip");
        }
    }
}
