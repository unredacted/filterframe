//! One tick: read the world, decide what should be true, converge the
//! difference.
//!
//! The loop is level-triggered. It does not react to events; it re-derives the
//! desired set from the whole mitigation list every tick and compares it with
//! what the speaker actually holds. That is what makes every failure mode a
//! retry rather than a missed message, and what makes a restart free — there is
//! no accumulated position to rebuild, because desired state is recomputed from
//! scratch each time.
//!
//! # The one branch that matters
//!
//! A stale view can **engage** but can never **disengage**. That is not
//! discipline, it is structure: [`filterframe_common::MitigationView`]'s stale
//! variant carries no mitigation list, so there is nothing to derive a desired
//! set from, and [`converge_hold_only`] has no code path that withdraws. An
//! unreachable policy engine and a world with no attacks look identical over
//! HTTP, and the difference between them is a customer outage.

use std::collections::BTreeSet;

use filterframe_common::bgp::{OriginateRequest, PathKey, RouteOriginator};
use filterframe_common::config::Config;
use filterframe_common::mitigation::MitigationView;
use filterframe_common::plan::{Plan, desired_state};
use filterframe_policy::PolicySource;

/// What one tick did, for the log line and the metrics.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TickOutcome {
    pub fresh: bool,
    pub mitigations: usize,
    pub desired: usize,
    pub originated: usize,
    pub withdrawn: usize,
    pub unhandled: usize,
    /// Operations that failed this tick. They are not errors: the next tick
    /// re-derives the same desired state and tries again, which is the entire
    /// recovery mechanism.
    pub failed: usize,
    /// Set when the view was stale, naming why, for the log.
    pub stale_reason: Option<String>,
}

/// Ties the policy source, the planner and the speaker together.
pub struct Reconciler<P, S> {
    config: Config,
    policy: P,
    speaker: S,
}

impl<P, S> Reconciler<P, S>
where
    P: PolicySource,
    S: RouteOriginator,
{
    pub fn new(config: Config, policy: P, speaker: S) -> Self {
        Self {
            config,
            policy,
            speaker,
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

    /// Run one full step.
    pub async fn tick(&mut self) -> TickOutcome {
        let view = self.policy.poll().await;

        let Some(mitigations) = view.fresh() else {
            let why = match &view {
                MitigationView::Stale { why, .. } => why.to_string(),
                MitigationView::Fresh(_) => unreachable!("fresh() returned None for a fresh view"),
            };
            return self.converge_hold_only(&why).await;
        };

        let plan = desired_state(&self.config, mitigations);
        let mut outcome = TickOutcome {
            fresh: true,
            mitigations: mitigations.len(),
            desired: plan.engagements.len(),
            unhandled: plan.unhandled().count(),
            ..Default::default()
        };

        let want: BTreeSet<PathKey> = plan
            .engagements
            .iter()
            .map(|e| PathKey {
                prefix: e.prefix,
                tier: e.tier,
            })
            .collect();

        let have: BTreeSet<PathKey> = match self.speaker.list_originated().await {
            Ok(v) => v.into_iter().collect(),
            Err(e) => {
                // We cannot see what we hold, so we cannot compute a
                // difference. Doing nothing is right: the next tick retries,
                // and nothing was torn down on the strength of a failed read.
                tracing::warn!(error = %e, "cannot read what the speaker holds; skipping this tick");
                outcome.failed += 1;
                return outcome;
            }
        };

        for key in want.difference(&have) {
            match self.originate(&plan, key).await {
                Ok(()) => outcome.originated += 1,
                Err(()) => outcome.failed += 1,
            }
        }

        // Only reachable from a fresh view. This is the line that would have to
        // be moved to break the invariant, and moving it would mean giving the
        // stale branch a mitigation list it does not have.
        for key in have.difference(&want) {
            match self.speaker.withdraw(key).await {
                Ok(_) => {
                    tracing::info!(path = %key, "withdrawn");
                    outcome.withdrawn += 1;
                }
                Err(e) => {
                    // Withdrawals are the safe direction, so a failure here is
                    // simply retried next tick, forever if need be.
                    tracing::warn!(path = %key, error = %e, "withdraw failed; will retry");
                    outcome.failed += 1;
                }
            }
        }

        outcome
    }

    /// The stale path.
    ///
    /// Deliberately has no access to a mitigation list and therefore no way to
    /// compute a withdrawal. It exists as its own function so that "what
    /// happens when the policy engine is unreachable" is one readable place
    /// rather than a branch buried in the middle of the tick.
    async fn converge_hold_only(&mut self, why: &str) -> TickOutcome {
        let originated = self
            .speaker
            .list_originated()
            .await
            .map(|v| v.len())
            .unwrap_or(0);

        tracing::warn!(
            reason = %why,
            holding = originated,
            "policy source is stale; holding every engagement and withdrawing nothing"
        );

        TickOutcome {
            fresh: false,
            stale_reason: Some(why.to_string()),
            ..Default::default()
        }
    }

    async fn originate(&self, plan: &Plan, key: &PathKey) -> Result<(), ()> {
        let Some(req) = self.build_request(plan, key) else {
            // No peer is authorised for this tier. The config validator refuses
            // this at load, so reaching it means the peer list changed shape
            // underneath us; say so rather than announcing to nobody.
            tracing::error!(path = %key, "no peer allows this tier; not announcing");
            return Err(());
        };

        match self.speaker.originate(&req).await {
            Ok(_submitted) => {
                // `Submitted` is not confirmation, and nothing here treats it as
                // one: the next tick re-reads what the speaker holds, and a path
                // that never landed simply reappears in `want - have`.
                tracing::info!(
                    path = %key,
                    peers = req.peers.len(),
                    "originated"
                );
                Ok(())
            }
            Err(e) => {
                tracing::warn!(path = %key, error = %e, "originate failed; will retry");
                Err(())
            }
        }
    }

    /// Resolve which peers a path is offered to, and with which communities.
    ///
    /// Returns `None` when no configured peer allows the tier — announcing to
    /// nobody is not a degraded success.
    fn build_request(&self, plan: &Plan, key: &PathKey) -> Option<OriginateRequest> {
        let peers: Vec<_> = self
            .config
            .peers
            .iter()
            .filter(|p| p.allow_tiers.contains(&key.tier))
            .collect();
        if peers.is_empty() {
            return None;
        }

        // Communities are per-peer in configuration, and the union is taken
        // here only because the mock speaker holds one path per key. The real
        // backends re-resolve per peer at send time, which is where a provider
        // that wants a different blackhole community gets it.
        let mut communities = Vec::new();
        for p in &peers {
            for c in &p.communities {
                if !communities.contains(c) {
                    communities.push(*c);
                }
            }
        }

        let _ = plan;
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
/// Only emitted when something changed or the view is stale. At a two-second
/// tick, a line per tick is forty-three thousand a day, and the six that matter
/// would be buried in it.
pub fn tick_log_line(outcome: &TickOutcome) -> Option<String> {
    if !outcome.fresh {
        return None; // already logged with its reason, at warn
    }
    if outcome.originated == 0 && outcome.withdrawn == 0 && outcome.failed == 0 {
        return None;
    }
    Some(format!(
        "converged: +{} -{} ({} desired, {} mitigations{})",
        outcome.originated,
        outcome.withdrawn,
        outcome.desired,
        outcome.mitigations,
        if outcome.failed > 0 {
            format!(", {} failed and will retry", outcome.failed)
        } else {
            String::new()
        }
    ))
}
