//! One tick: read the world, decide what should be true, converge the
//! difference.
//!
//! The loop is level-triggered. It does not react to events; it re-derives the
//! desired set every tick and compares it with what the speaker actually holds.
//! That is what makes every failure mode a retry rather than a missed message,
//! and what makes a restart cheap — there is no accumulated position to
//! rebuild, because desired state is recomputed from scratch each time.
//!
//! # Two paths, and what separates them
//!
//! On a **fresh** view the planner turns the mitigation list into engagements,
//! each tier module refines them with its own guards and damping, and the
//! reconciler converges on the union.
//!
//! On a **stale** view there is no mitigation list — [`MitigationView::Stale`]
//! carries none — so the planner is never reached and the modules are asked
//! only what they are already holding. Nothing can be released for lack of
//! demand, because there is no demand to be absent from.
//!
//! # Confirmation comes before the decision
//!
//! Between reading what the speaker holds and asking the modules what they want,
//! the tick gathers advertisement verdicts for every path held and hands them to
//! whichever module owns it. That ordering is deliberate: whether a scrubber
//! actually took a path is an *input* to the divert sequence, not a report on it,
//! and without it that sequence has nothing that can move it out of `announcing`.
//!
//! It happens on the stale path too. A quorum lost while diverted has to be
//! acted on whether or not the policy engine is reachable — the two facts are
//! unrelated, and the dangerous one is the quorum.
//!
//! # The one thing a stale view may still withdraw
//!
//! A module's own ceiling. `max-lifetime` measures how long an engagement has
//! stood *unconfirmed*, and it keeps running while the policy engine is
//! unreachable — because otherwise an engine that never comes back would leave
//! an address dark forever. It is a bounded, operator-configured exception, and
//! it is deliberately the only one: absence of demand never releases anything
//! on this path, only expiry of a clock the operator set.

use std::collections::BTreeSet;
use std::time::Instant;

use filterframe_common::bgp::{
    Advertisement, Fidelity, OriginateRequest, PathKey, RibObserver, RouteOriginator,
};
use filterframe_common::config::Config;
use filterframe_common::mitigation::MitigationView;
use filterframe_common::module::{PathEvidence, ReturnPath, TierModule};
use filterframe_common::plan::desired_state;
use filterframe_policy::PolicySource;

/// The weakest verdict allowed to count toward a quorum.
///
/// [`Fidelity::PolicyEligible`] is the floor because it is the weakest thing
/// that says anything about the *world*: the path is best for the peer and
/// passes its export policy. Everything below it —
/// [`Fidelity::Synthetic`] — establishes only that a local function call
/// returned, and a prefix must never be suppressed toward transit on the
/// strength of that. It is also why observe mode never reaches a quorum: the
/// mock's ceiling is `Synthetic`, so a diversion cannot be half-believed there.
const MIN_QUORUM_FIDELITY: Fidelity = Fidelity::PolicyEligible;

/// What one tick did, for the log line and the metrics.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TickOutcome {
    pub fresh: bool,
    pub mitigations: usize,
    pub desired: usize,
    pub originated: usize,
    pub withdrawn: usize,
    pub unhandled: usize,
    /// Engagements a module declined: the path, the metric label, and a
    /// sentence. Counted rather than dropped — an operator needs to know a
    /// guard fired, which one, and why.
    pub refused: Vec<(PathKey, &'static str, String)>,
    /// Engagements no longer demanded but still held while a dwell runs.
    pub dwelling: usize,
    /// Operations that failed this tick. Not errors: the next tick re-derives
    /// the same desired state and tries again, which is the whole recovery
    /// mechanism.
    pub failed: usize,
    pub stale_reason: Option<String>,
    /// Where each module's own multi-step sequences have got to.
    ///
    /// Collected because the announcement list cannot show it: a prefix
    /// announced to a scrubber but not yet diverted looks exactly like a
    /// finished engagement from outside the module.
    pub progress: Vec<String>,
}

/// Ties the policy source, the planner, the tier modules and the speaker
/// together.
pub struct Reconciler<P, S> {
    config: Config,
    policy: P,
    speaker: S,
    modules: Vec<Box<dyn TierModule>>,
    /// Whether startup adoption has run. Deferred to the first tick because it
    /// needs the speaker, which may not be reachable at construction.
    adopted: bool,
}

impl<P, S> Reconciler<P, S>
where
    P: PolicySource,
    S: RouteOriginator + RibObserver,
{
    pub fn new(config: Config, policy: P, speaker: S, modules: Vec<Box<dyn TierModule>>) -> Self {
        Self {
            config,
            policy,
            speaker,
            modules,
            adopted: false,
        }
    }

    /// Replace the running configuration after a reload.
    ///
    /// Only reached for changes `restart_only_delta` allowed, so the peer list
    /// and the authority boundary cannot move underneath a live desired set.
    pub fn reconfigure(&mut self, config: Config) {
        self.config = config;
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Tell every module whether the return path is usable.
    ///
    /// Forwarded rather than queried, because the probe runs on a faster
    /// cadence than the tick: a tunnel dying while diverted must not wait out a
    /// tick interval to be noticed.
    pub fn set_return_path(&mut self, path: ReturnPath, now: Instant) {
        for module in &mut self.modules {
            module.set_return_path(path, now);
        }
    }

    /// Everything the speaker currently holds, for `status` and the metrics.
    ///
    /// Read from the speaker rather than from the modules: what is actually
    /// announced is the thing an operator needs, and the two can legitimately
    /// differ for a tick while convergence catches up.
    pub async fn engagements(&self) -> Vec<PathKey> {
        self.speaker.list_originated().await.unwrap_or_default()
    }

    /// What every module wants remembered across a restart.
    pub fn journal(&self) -> std::collections::BTreeMap<String, String> {
        self.modules
            .iter()
            .filter_map(|m| {
                m.journal()
                    .map(|blob| (m.tier().as_str().to_string(), blob))
            })
            .collect()
    }

    /// Hand each module back its own journal.
    ///
    /// Runs before the first tick, so recovery has decided which way each
    /// sequence was going before anything is converged. Without it the
    /// reconciler would see paths no module claims and withdraw them.
    pub fn restore_journal(
        &mut self,
        blobs: &std::collections::BTreeMap<String, String>,
        now: Instant,
    ) {
        for module in &mut self.modules {
            if let Some(blob) = blobs.get(module.tier().as_str()) {
                module.restore_journal(blob, now);
            }
        }
    }

    /// Run one full step.
    pub async fn tick(&mut self, now: Instant) -> TickOutcome {
        let mut outcome = TickOutcome::default();

        // **One read of the speaker per tick**, shared by adoption and the
        // difference computed below.
        //
        // These used to be two separate reads, and the pair had a hole in it: a
        // transient failure on the adoption read followed by a success on the
        // convergence read produced a tick where no module had adopted anything
        // and every inherited path therefore looked like surplus. Reading once
        // makes that unrepresentable — either we know what we hold and adopt it,
        // or we know nothing and do nothing.
        let held = match self.speaker.list_originated().await {
            Ok(v) => v,
            Err(e) => {
                // We cannot see what we hold, so we cannot compute a
                // difference. Doing nothing is right: the next tick retries,
                // and nothing was torn down on the strength of a failed read.
                tracing::warn!(error = %e, "cannot read what the speaker holds; skipping this tick");
                outcome.failed += 1;
                return outcome;
            }
        };
        self.adopt_once(&held, now);

        // Confirmation evidence is gathered *before* the modules decide, because
        // whether the scrubber actually took a path is an input to the divert
        // sequence rather than a report on it.
        self.observe_paths(&held, now).await;

        let have: BTreeSet<PathKey> = held.into_iter().collect();

        let view = self.policy.poll().await;

        // Whether the planner is reached at all is the entire difference
        // between the two paths, and it is decided by the type: `fresh()`
        // returns a list or it does not.
        let want: BTreeSet<PathKey> = match view.fresh() {
            Some(mitigations) => {
                let plan = desired_state(&self.config, mitigations);
                outcome.fresh = true;
                outcome.mitigations = mitigations.len();
                outcome.desired = plan.engagements.len();
                outcome.unhandled = plan.unhandled().count();

                let mut want = BTreeSet::new();
                for module in &mut self.modules {
                    let refined = module.refine(&plan.engagements, now);
                    outcome.refused.extend(
                        refined
                            .refused
                            .iter()
                            .map(|(k, r)| (k.clone(), r.label(), r.describe())),
                    );
                    outcome.dwelling += refined.dwelling.len();
                    want.extend(refined.effective);
                }
                want
            }
            None => {
                let why = match &view {
                    MitigationView::Stale { why, .. } => why.to_string(),
                    MitigationView::Fresh(_) => unreachable!("fresh() disagreed with itself"),
                };
                outcome.stale_reason = Some(why.clone());

                let mut want = BTreeSet::new();
                for module in &mut self.modules {
                    // No desired set is passed, because there is none. The
                    // ceiling is the only rule that can still remove anything.
                    let refined = module.hold_only(now);
                    outcome.refused.extend(
                        refined
                            .refused
                            .iter()
                            .map(|(k, r)| (k.clone(), r.label(), r.describe())),
                    );
                    want.extend(refined.effective);
                }

                tracing::warn!(
                    reason = %why,
                    holding = want.len(),
                    "policy source is stale; holding every engagement and releasing nothing \
                     except what its own ceiling has expired"
                );
                want
            }
        };

        for key in want.difference(&have) {
            match self.originate(key).await {
                Ok(()) => outcome.originated += 1,
                Err(()) => outcome.failed += 1,
            }
        }

        for key in have.difference(&want) {
            match self.speaker.withdraw(key).await {
                Ok(_) => {
                    tracing::info!(path = %key, "withdrawn");
                    outcome.withdrawn += 1;
                }
                Err(e) => {
                    // Withdrawals are the safe direction, so a failure here is
                    // retried next tick, forever if need be.
                    tracing::warn!(path = %key, error = %e, "withdraw failed; will retry");
                    outcome.failed += 1;
                }
            }
        }

        outcome.progress = self.modules.iter().flat_map(|m| m.progress(now)).collect();

        outcome
    }

    /// Ask the speaker what it can establish about each path we hold, and hand
    /// the answer to whichever module owns it.
    ///
    /// This is the wire between [`RibObserver`] and the divert sequence, and
    /// without it that sequence has no way to learn whether its announcement
    /// landed — it announces to the scrubber and waits there indefinitely while
    /// transit keeps carrying the prefix.
    async fn observe_paths(&mut self, held: &[PathKey], now: Instant) {
        // A backend that cannot establish anything stronger than a local
        // function call has no evidence worth gathering, and asking anyway would
        // manufacture a verdict out of nothing.
        if self.speaker.max_fidelity() < MIN_QUORUM_FIDELITY {
            return;
        }

        let peers = match self.speaker.peers().await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read peer state; no quorum evidence this tick");
                return;
            }
        };

        // Gathered into owned values first: the queries borrow the config to
        // resolve peers, and handing the results to the modules needs them
        // mutably.
        let mut gathered: Vec<(PathKey, PathEvidence)> = Vec::new();
        for key in held {
            // Peers are matched by address, not by name: a sidecar names its
            // neighbours by address and knows nothing of the names an operator
            // chose, so the configured name is not a join key.
            let targets: Vec<(String, u64)> = self
                .config
                .peers
                .iter()
                .filter(|c| c.allow_tiers.contains(&key.tier))
                .filter_map(|c| c.address)
                .filter_map(|addr| peers.iter().find(|p| p.address == addr))
                .map(|p| (p.name.clone(), p.epoch))
                .collect();
            if targets.is_empty() {
                continue;
            }

            let mut evidence = PathEvidence::default();
            for (peer, epoch) in &targets {
                match self.speaker.advertised(peer, key.prefix).await {
                    Ok(Advertisement::Advertised {
                        fidelity,
                        peer_epoch,
                    }) if peer_epoch == *epoch && fidelity >= MIN_QUORUM_FIDELITY => {
                        evidence.confirmed = evidence.confirmed.saturating_add(1);
                    }
                    // Settled and negative: an export policy will not relent and
                    // a prefix limit will not un-reach itself, so waiting out the
                    // deadline would only delay the alert.
                    Ok(Advertisement::Suppressed { .. }) => {
                        evidence.settled_negative = evidence.settled_negative.saturating_add(1);
                    }
                    // Absent, Unknown, a verdict from a session that has since
                    // flapped, or one too weak to count: no information. Counting
                    // any of these as a "no" would unwind a sequence that is
                    // merely still in progress.
                    Ok(_) => {}
                    Err(e) => {
                        tracing::debug!(path = %key, %peer, error = %e, "no verdict from this peer");
                    }
                }
            }
            gathered.push((key.clone(), evidence));
        }

        for (key, evidence) in gathered {
            for module in &mut self.modules {
                module.observe(&key, evidence, now);
            }
        }
    }

    /// Hand the modules whatever a previous incarnation left announced.
    ///
    /// Without this, a restarted daemon would see paths in `have` that no
    /// module claims, compute them as surplus, and withdraw the lot — turning
    /// every restart into a mass teardown. Adoption runs once, on the first
    /// tick rather than at construction, because the speaker may not be
    /// reachable when the daemon starts and refusing to start over that would
    /// be worse.
    ///
    /// Takes the list the caller already read rather than reading its own. That
    /// is what makes "converged without having adopted" unrepresentable: the
    /// only path to convergence runs through a successful read, and that same
    /// read is the one adoption saw.
    fn adopt_once(&mut self, existing: &[PathKey], now: Instant) {
        if self.adopted {
            return;
        }
        if !existing.is_empty() {
            tracing::info!(
                count = existing.len(),
                "adopting engagements left by a previous run"
            );
        }
        for module in &mut self.modules {
            module.adopt(Box::new(existing.iter().cloned()), now);
        }
        self.adopted = true;
    }

    async fn originate(&self, key: &PathKey) -> Result<(), ()> {
        let Some(req) = self.build_request(key) else {
            // The config validator refuses this at load, so reaching it means
            // the peer list changed shape underneath us. Announcing to nobody
            // is not a degraded success.
            tracing::error!(path = %key, "no peer allows this tier; not announcing");
            return Err(());
        };

        match self.speaker.originate(&req).await {
            Ok(_submitted) => {
                // `Submitted` is not confirmation, and nothing here treats it as
                // one: the next tick re-reads what the speaker holds, and a path
                // that never landed simply reappears in `want - have`.
                tracing::info!(path = %key, peers = req.peers.len(), "originated");
                Ok(())
            }
            Err(e) => {
                tracing::warn!(path = %key, error = %e, "originate failed; will retry");
                Err(())
            }
        }
    }

    /// Resolve which peers a path is offered to, and with which communities.
    fn build_request(&self, key: &PathKey) -> Option<OriginateRequest> {
        let peers: Vec<_> = self
            .config
            .peers
            .iter()
            .filter(|p| p.allow_tiers.contains(&key.tier))
            .collect();
        if peers.is_empty() {
            return None;
        }

        // The union is taken here only because the mock speaker holds one path
        // per key. The real backends re-resolve per peer at send time, which is
        // where a provider wanting a different blackhole community gets it.
        let mut communities = Vec::new();
        for p in &peers {
            for c in &p.communities {
                if !communities.contains(c) {
                    communities.push(*c);
                }
            }
        }

        Some(OriginateRequest {
            key: key.clone(),
            peers: peers.iter().map(|p| p.name.clone()).collect(),
            communities,
            next_hop: None,
        })
    }
}

/// A one-line summary of a tick, for the log.
///
/// Emitted only when something changed. At a two-second tick a line per tick is
/// forty-three thousand a day, and the six that matter would be buried in it.
pub fn tick_log_line(outcome: &TickOutcome) -> Option<String> {
    if !outcome.fresh {
        return None; // already logged with its reason, at warn
    }
    if outcome.originated == 0 && outcome.withdrawn == 0 && outcome.failed == 0 {
        return None;
    }
    Some(format!(
        "converged: +{} -{} ({} desired, {} mitigations{}{})",
        outcome.originated,
        outcome.withdrawn,
        outcome.desired,
        outcome.mitigations,
        if outcome.refused.is_empty() {
            String::new()
        } else {
            format!(", {} refused", outcome.refused.len())
        },
        if outcome.failed > 0 {
            format!(", {} failed and will retry", outcome.failed)
        } else {
            String::new()
        }
    ))
}
