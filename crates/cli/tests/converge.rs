//! The convergence loop, driven by a scripted policy source and an
//! instrumented speaker.
//!
//! These are the highest-value tests in the project. They assert on the
//! *sequence of BGP operations*, because that is what the safety properties are
//! actually about — not on internal state, which can be right while the wire
//! behaviour is wrong.
//!
//! The one that must never be deleted is `stale_never_tears_down`. It is
//! table-driven over every way a poll can fail, so adding a new failure mode
//! without adding a row should feel uncomfortable.

use std::time::Duration;

use filterframe_bgp::mock::{Call, MockSpeaker};
use filterframe_common::Config;
use filterframe_common::mitigation::{
    ActionType, Mitigation, MitigationStatus, MitigationView, StaleReason,
};
use filterframe_common::module::TierModule;
use filterframe_policy::PolicySource;
use filterframe_rtbh::RtbhModule;
use std::time::Instant;

// The binary's own reconciler, compiled into this test. The allow is scoped to
// this copy: the daemon uses every item here, but an integration test exercises
// only the ones it needs, and dead-code warnings fire per compilation unit.
#[path = "../src/reconcile.rs"]
#[allow(dead_code)]
mod reconcile;

use reconcile::Reconciler;

const CFG: &str = r#"
global
  node-id test1
  tier-rule rtbh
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

fn config() -> Config {
    Config::parse(CFG).expect("test config must parse")
}

fn mitigation(id: &str, victim: &str) -> Mitigation {
    Mitigation {
        id: id.into(),
        victim: victim.parse().unwrap(),
        status: MitigationStatus::Active,
        action: ActionType::Discard,
        vector: "udp_flood".into(),
        customer: None,
        pop: None,
        acknowledged: false,
        age: Duration::from_secs(30),
        ttl_remaining: Some(Duration::from_secs(90)),
        bps: None,
    }
}

/// A policy source that replays a script, so a test can say exactly what the
/// engine did on each tick.
struct Scripted {
    steps: Vec<MitigationView>,
    at: usize,
}

impl Scripted {
    fn new(steps: Vec<MitigationView>) -> Self {
        Self { steps, at: 0 }
    }

    fn fresh(sets: Vec<Vec<Mitigation>>) -> Self {
        Self::new(sets.into_iter().map(MitigationView::Fresh).collect())
    }
}

impl PolicySource for Scripted {
    async fn poll(&mut self) -> MitigationView {
        // The last step repeats, so a test can tick past the end of its script.
        let v = self
            .steps
            .get(self.at)
            .or_else(|| self.steps.last())
            .cloned_view();
        self.at += 1;
        v
    }
}

/// `MitigationView` is deliberately not `Clone` in the library — cloning a view
/// is not something the daemon should ever do. The test harness needs it, so it
/// is rebuilt here rather than weakening the type.
trait ClonedView {
    fn cloned_view(&self) -> MitigationView;
}

impl ClonedView for Option<&MitigationView> {
    fn cloned_view(&self) -> MitigationView {
        match self {
            Some(MitigationView::Fresh(m)) => MitigationView::Fresh(m.clone()),
            Some(MitigationView::Stale { last_fresh_at, why }) => MitigationView::Stale {
                last_fresh_at: *last_fresh_at,
                why: why.clone(),
            },
            None => MitigationView::Fresh(vec![]),
        }
    }
}

fn stale(why: StaleReason) -> MitigationView {
    MitigationView::Stale {
        last_fresh_at: None,
        why,
    }
}

/// The RTBH module with its damping wound right down, so tests that are about
/// convergence are not also about dwell timers. The damping itself has its own
/// tests in the module crate.
fn modules() -> Vec<Box<dyn TierModule>> {
    use filterframe_common::config::{ModuleSection, RawDirective};
    let mut m = RtbhModule::new();
    m.configure(&ModuleSection {
        name: "rtbh".into(),
        directives: vec![RawDirective {
            key: "withdraw-hold".into(),
            args: vec!["0s".into()],
            line: 1,
        }],
        line: 0,
    })
    .unwrap();
    vec![Box::new(m)]
}

async fn speaker() -> MockSpeaker {
    MockSpeaker::new()
        .with_peers(&[("t1", "203.0.113.1")])
        .await
}

// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_new_mitigation_is_announced_once() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "198.51.100.5")]]),
        s.clone(),
        modules(),
    );

    let out = r.tick(Instant::now()).await;
    assert!(out.fresh);
    assert_eq!(out.originated, 1);
    assert_eq!(s.originated().await.len(), 1);

    // A second tick with the same world must do nothing at all. Level-triggered
    // convergence means a steady state is silent.
    s.clear_calls().await;
    let out = r.tick(Instant::now()).await;
    assert_eq!(out.originated, 0);
    assert_eq!(out.withdrawn, 0);
    assert!(
        s.mutating_calls().await.is_empty(),
        "a steady state must produce no BGP activity"
    );
}

#[tokio::test]
async fn an_ended_mitigation_is_withdrawn() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "198.51.100.5")], vec![]]),
        s.clone(),
        modules(),
    );

    r.tick(Instant::now()).await;
    assert_eq!(s.originated().await.len(), 1);

    let out = r.tick(Instant::now()).await;
    assert_eq!(out.withdrawn, 1);
    assert!(s.originated().await.is_empty());
}

/// **The test that must never be deleted.**
///
/// Table-driven over every way a poll can fail. If a new stale reason is added
/// without a row here, that is the signal to add one.
#[tokio::test]
async fn stale_never_tears_down() {
    let reasons = [
        StaleReason::Unreachable("connection refused".into()),
        StaleReason::RateLimited {
            retry_after: Some(Duration::from_secs(30)),
        },
        StaleReason::RateLimited { retry_after: None },
        StaleReason::Unauthorized("401".into()),
        StaleReason::Malformed("expected an object".into()),
        StaleReason::Pagination("has_more with no cursor".into()),
        StaleReason::UnconfirmedEmpty { seen: 1, needed: 3 },
    ];

    for reason in reasons {
        let s = speaker().await;
        let mut r = Reconciler::new(
            config(),
            Scripted::new(vec![
                MitigationView::Fresh(vec![mitigation("m1", "198.51.100.5")]),
                stale(reason.clone()),
            ]),
            s.clone(),
            modules(),
        );

        r.tick(Instant::now()).await;
        assert_eq!(s.originated().await.len(), 1, "setup failed for {reason:?}");

        s.clear_calls().await;
        // Twenty ticks of sustained failure. There is no age at which "I cannot
        // reach my policy engine" becomes "there is no attack".
        for _ in 0..20 {
            let out = r.tick(Instant::now()).await;
            assert!(!out.fresh, "{reason:?} should be stale");
            assert_eq!(out.withdrawn, 0, "{reason:?} withdrew something");
        }

        let withdrawals: Vec<_> = s
            .mutating_calls()
            .await
            .into_iter()
            .filter(|c| matches!(c, Call::Withdraw(_)))
            .collect();
        assert!(
            withdrawals.is_empty(),
            "{reason:?} produced withdrawals: {withdrawals:?}"
        );
        assert_eq!(
            s.originated().await.len(),
            1,
            "{reason:?} lost the engagement"
        );
    }
}

/// Recovery must be automatic and must not re-announce what is already held.
#[tokio::test]
async fn recovering_from_stale_does_not_churn() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::new(vec![
            MitigationView::Fresh(vec![mitigation("m1", "198.51.100.5")]),
            stale(StaleReason::Unreachable("down".into())),
            MitigationView::Fresh(vec![mitigation("m1", "198.51.100.5")]),
        ]),
        s.clone(),
        modules(),
    );

    r.tick(Instant::now()).await;
    r.tick(Instant::now()).await;
    s.clear_calls().await;

    let out = r.tick(Instant::now()).await;
    assert!(out.fresh);
    assert_eq!(out.originated, 0, "already held; must not re-announce");
    assert!(s.mutating_calls().await.is_empty());
}

/// A mitigation that disappears for one tick and comes back must produce no BGP
/// activity at all — not a withdraw followed by an announce.
///
/// Damping proper lands with the tier modules; this asserts the weaker property
/// the level-triggered loop already gives, which is that nothing is re-announced
/// while it is continuously wanted.
#[tokio::test]
async fn a_continuously_wanted_engagement_is_never_touched_again() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![
            vec![mitigation("m1", "198.51.100.5")],
            vec![mitigation("m1", "198.51.100.5")],
            vec![mitigation("m1", "198.51.100.5")],
        ]),
        s.clone(),
        modules(),
    );

    r.tick(Instant::now()).await;
    s.clear_calls().await;
    r.tick(Instant::now()).await;
    r.tick(Instant::now()).await;

    assert!(
        s.mutating_calls().await.is_empty(),
        "expected silence, got {:?}",
        s.mutating_calls().await
    );
}

/// Two victims inside one prefix are two host routes, and each releases on its
/// own — the RTBH tier acts on the victim, not the aggregate.
#[tokio::test]
async fn sibling_victims_are_independent_host_routes() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![
            vec![
                mitigation("m1", "198.51.100.5"),
                mitigation("m2", "198.51.100.9"),
            ],
            vec![mitigation("m1", "198.51.100.5")],
        ]),
        s.clone(),
        modules(),
    );

    let out = r.tick(Instant::now()).await;
    assert_eq!(out.originated, 2);

    let out = r.tick(Instant::now()).await;
    assert_eq!(out.withdrawn, 1);
    assert_eq!(s.originated().await.len(), 1);
}

/// A victim outside the authority boundary must produce no announcement, and
/// must be counted rather than silently dropped.
#[tokio::test]
async fn a_victim_outside_the_authority_is_counted_not_announced() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "203.0.113.77")]]),
        s.clone(),
        modules(),
    );

    let out = r.tick(Instant::now()).await;
    assert_eq!(out.originated, 0);
    assert_eq!(out.unhandled, 1);
    assert!(s.mutating_calls().await.is_empty());
}

/// A failed origination is retried by the next tick, because desired state is
/// recomputed rather than remembered. That is the whole recovery mechanism.
#[tokio::test]
async fn a_failed_origination_is_retried_next_tick() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "198.51.100.5")]]),
        s.clone(),
        modules(),
    );

    s.inject(filterframe_bgp::mock::Fault::Unreachable).await;
    let out = r.tick(Instant::now()).await;
    assert_eq!(out.originated, 0);
    assert_eq!(out.failed, 1);
    assert!(s.originated().await.is_empty());

    let out = r.tick(Instant::now()).await;
    assert_eq!(out.originated, 1, "the next tick must retry");
}

/// If the speaker cannot say what it holds, no difference can be computed — and
/// acting on a difference computed from nothing is how everything gets
/// withdrawn at once.
#[tokio::test]
async fn an_unreadable_speaker_produces_no_actions() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "198.51.100.5")]]),
        s.clone(),
        modules(),
    );
    r.tick(Instant::now()).await;

    s.clear_calls().await;
    s.inject(filterframe_bgp::mock::Fault::Unreachable).await;
    // The injected fault lands on list_originated, which is the first call the
    // tick makes against the speaker.
    let out = r.tick(Instant::now()).await;
    assert_eq!(out.withdrawn, 0);
    assert_eq!(out.originated, 0);
}

/// The branch that guards the whole loop: an unreadable RIB must not be read as
/// an empty one. A difference computed against nothing makes every held path
/// look like surplus, which is a mass teardown.
///
/// Distinct from `an_unreadable_speaker_produces_no_actions` in that the desired
/// set here is genuinely empty, so a tick that *did* proceed would withdraw —
/// the assertion has something to catch.
#[tokio::test]
async fn an_unreadable_speaker_does_not_withdraw_what_it_holds() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::new(vec![
            MitigationView::Fresh(vec![mitigation("m1", "198.51.100.5")]),
            MitigationView::Fresh(vec![]),
        ]),
        s.clone(),
        modules(),
    );

    r.tick(Instant::now()).await;
    assert_eq!(s.originated().await.len(), 1, "setup failed");

    // The demand is gone this tick, so a proceeding tick would withdraw. The
    // read fails instead, and a failed read must decide nothing.
    s.clear_calls().await;
    s.inject(filterframe_bgp::mock::Fault::Unreachable).await;
    let out = r.tick(Instant::now()).await;

    assert_eq!(out.failed, 1, "the failed read must be counted");
    assert_eq!(out.withdrawn, 0);
    assert!(
        s.mutating_calls().await.is_empty(),
        "a failed read produced BGP activity: {:?}",
        s.mutating_calls().await
    );
    assert_eq!(
        s.originated().await.len(),
        1,
        "the engagement was withdrawn on the strength of a read that failed"
    );
}

/// Adoption and convergence must come from the *same* read of the speaker.
///
/// When they were two reads, a transient failure on the first deferred adoption
/// while the second succeeded — so the modules claimed nothing, every inherited
/// path computed as surplus, and a restart became a mass teardown.
#[tokio::test]
async fn a_failed_read_cannot_converge_without_having_adopted() {
    use filterframe_common::bgp::{OriginateRequest, PathKey, RouteOriginator};
    use filterframe_common::config::Tier;

    let s = speaker().await;
    // A path left behind by a previous incarnation.
    let inherited = PathKey {
        prefix: "198.51.100.5/32".parse().unwrap(),
        tier: Tier::Rtbh,
    };
    let _ = s
        .originate(&OriginateRequest {
            key: inherited.clone(),
            peers: vec!["t1".into()],
            communities: vec![],
            next_hop: None,
        })
        .await;

    // The engine reports nothing active, so anything not adopted is surplus.
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![]]),
        s.clone(),
        modules(),
    );

    s.clear_calls().await;
    s.inject(filterframe_bgp::mock::Fault::Unreachable).await;
    let out = r.tick(Instant::now()).await;
    assert_eq!(out.failed, 1);
    assert_eq!(
        s.originated().await.len(),
        1,
        "an inherited path was withdrawn by a tick that never adopted it"
    );

    // The next tick reads successfully, adopts, and only then may release.
    let out = r.tick(Instant::now()).await;
    assert_eq!(out.failed, 0, "the retry must succeed");
}

/// An unknown outcome is not a failure. The path may well have landed, so the
/// next tick must see it as held rather than announcing it a second time.
#[tokio::test]
async fn an_unknown_outcome_does_not_cause_a_double_announce() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "198.51.100.5")]]),
        s.clone(),
        modules(),
    );

    s.inject(filterframe_bgp::mock::Fault::Unknown).await;
    r.tick(Instant::now()).await;

    s.clear_calls().await;
    let out = r.tick(Instant::now()).await;
    assert_eq!(
        out.originated, 0,
        "the path was already recorded; announcing again would be a duplicate"
    );
    assert!(s.mutating_calls().await.is_empty());
}

/// An empty world is a real answer, and the only one that legitimately releases
/// everything. It is what distinguishes a working teardown from the stale case.
#[tokio::test]
async fn a_confirmed_empty_world_does_release() {
    let s = speaker().await;
    let mut r = Reconciler::new(
        config(),
        Scripted::fresh(vec![vec![mitigation("m1", "198.51.100.5")], vec![]]),
        s.clone(),
        modules(),
    );

    r.tick(Instant::now()).await;
    assert_eq!(s.originated().await.len(), 1);

    r.tick(Instant::now()).await;
    assert!(
        s.originated().await.is_empty(),
        "a fresh empty view must release, or nothing could ever end"
    );
}
