//! An in-memory speaker that records everything and announces nothing.
//!
//! Two jobs, and they pull in the same direction.
//!
//! In production it backs `mode observe`: the daemon polls, plans, and
//! converges for real, and every announcement lands here instead of on a
//! router. That is how filterframe is meant to arrive on a node — running the
//! whole loop, with `status` showing exactly what it would do, before anyone
//! sets `enforce`.
//!
//! In tests it is the adversary. Every call is recorded so a test can assert on
//! the *sequence* of BGP operations, which is what the safety properties are
//! actually about — that a transit withdrawal never precedes a scrubber quorum,
//! that a single-tick dropout produces no calls at all. Faults can be injected
//! so that the failure branches are reachable without a router.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use filterframe_common::bgp::{
    Advertisement, BgpError, Fidelity, OriginateRequest, PathKey, PeerName, PeerStatus,
    RibObserver, RouteOriginator, SessionState, Submitted, UnknownReason,
};
use ipnet::IpNet;
use tokio::sync::Mutex;

/// One thing the daemon asked the speaker to do.
///
/// Recorded in order, because order is the property under test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Originate(PathKey),
    Withdraw(PathKey),
    ListOriginated,
    Peers,
    Advertised { peer: PeerName, prefix: IpNet },
}

/// A fault to inject on the next matching call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The speaker is unreachable.
    Unreachable,
    /// The outcome is genuinely unknown — the dangerous one, because the caller
    /// must re-verify rather than assume nothing happened.
    Unknown,
    /// A path is accepted and then never appears in any peer's adjacency, which
    /// is what a silently-filtered announcement looks like from here.
    AcceptButNeverAdvertise,
}

#[derive(Debug, Default)]
struct State {
    originated: HashMap<PathKey, OriginateRequest>,
    /// Paths that were accepted but must never show up as advertised.
    swallowed: Vec<PathKey>,
    calls: Vec<Call>,
    peers: Vec<PeerStatus>,
    fault: Option<Fault>,
}

/// An in-memory `RouteOriginator` + `RibObserver`.
#[derive(Clone, Default)]
pub struct MockSpeaker {
    state: Arc<Mutex<State>>,
}

impl MockSpeaker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare the peers this speaker pretends to have, all established.
    pub async fn with_peers(self, names: &[(&str, &str)]) -> Self {
        {
            let mut s = self.state.lock().await;
            s.peers = names
                .iter()
                .map(|(name, addr)| PeerStatus {
                    name: (*name).to_string(),
                    address: addr.parse().expect("test peer address must parse"),
                    state: SessionState::Established,
                    epoch: 1,
                    established_for: Some(Duration::from_secs(3600)),
                })
                .collect();
        }
        self
    }

    /// Every call made so far, in order.
    pub async fn calls(&self) -> Vec<Call> {
        self.state.lock().await.calls.clone()
    }

    /// Calls that changed something, which is usually what a test means when it
    /// says "no BGP activity".
    pub async fn mutating_calls(&self) -> Vec<Call> {
        self.state
            .lock()
            .await
            .calls
            .iter()
            .filter(|c| matches!(c, Call::Originate(_) | Call::Withdraw(_)))
            .cloned()
            .collect()
    }

    pub async fn clear_calls(&self) {
        self.state.lock().await.calls.clear();
    }

    /// What the speaker currently holds.
    pub async fn originated(&self) -> Vec<PathKey> {
        let mut v: Vec<_> = self.state.lock().await.originated.keys().cloned().collect();
        v.sort();
        v
    }

    /// Fail the next operation in a particular way.
    pub async fn inject(&self, fault: Fault) {
        self.state.lock().await.fault = Some(fault);
    }

    /// Take a session down, bumping its epoch — a flap, as far as any
    /// confirmation taken before now is concerned.
    pub async fn flap(&self, peer: &str) {
        let mut s = self.state.lock().await;
        if let Some(p) = s.peers.iter_mut().find(|p| p.name == peer) {
            p.epoch += 1;
            p.established_for = Some(Duration::ZERO);
        }
    }

    pub async fn set_session_state(&self, peer: &str, state: SessionState) {
        let mut s = self.state.lock().await;
        if let Some(p) = s.peers.iter_mut().find(|p| p.name == peer) {
            p.state = state;
        }
    }

    async fn take_fault(&self) -> Option<Fault> {
        self.state.lock().await.fault.take()
    }
}

impl RouteOriginator for MockSpeaker {
    async fn originate(&self, req: &OriginateRequest) -> Result<Submitted, BgpError> {
        match self.take_fault().await {
            Some(Fault::Unreachable) => {
                return Err(BgpError::Unreachable("mock: injected".into()));
            }
            Some(Fault::Unknown) => {
                // Recorded before returning: the whole point of an unknown
                // outcome is that the request may well have landed, and a test
                // asserting on recovery needs to see that it did.
                let mut s = self.state.lock().await;
                s.calls.push(Call::Originate(req.key.clone()));
                s.originated.insert(req.key.clone(), req.clone());
                return Err(BgpError::Unknown("mock: injected".into()));
            }
            Some(Fault::AcceptButNeverAdvertise) => {
                let mut s = self.state.lock().await;
                s.swallowed.push(req.key.clone());
            }
            None => {}
        }

        let mut s = self.state.lock().await;
        s.calls.push(Call::Originate(req.key.clone()));
        s.originated.insert(req.key.clone(), req.clone());
        Ok(Submitted {
            key: req.key.clone(),
            at: Instant::now(),
        })
    }

    async fn withdraw(&self, key: &PathKey) -> Result<Submitted, BgpError> {
        match self.take_fault().await {
            Some(Fault::Unreachable) => {
                return Err(BgpError::Unreachable("mock: injected".into()));
            }
            Some(Fault::Unknown) => return Err(BgpError::Unknown("mock: injected".into())),
            _ => {}
        }

        let mut s = self.state.lock().await;
        s.calls.push(Call::Withdraw(key.clone()));
        // Idempotent: withdrawing something absent succeeds, which is what lets
        // recovery re-assert desired state without checking first.
        s.originated.remove(key);
        s.swallowed.retain(|k| k != key);
        Ok(Submitted {
            key: key.clone(),
            at: Instant::now(),
        })
    }

    async fn list_originated(&self) -> Result<Vec<PathKey>, BgpError> {
        // `Unreachable` is the one fault a *read* can express, and it must be
        // honoured here: the reconciler's response to an unreadable RIB — do
        // nothing at all, because a difference computed from nothing withdraws
        // everything — is otherwise unreachable from a test, which is exactly
        // the branch a fault-injecting mock exists to reach.
        //
        // `Unknown` and `AcceptButNeverAdvertise` are mutation semantics: the
        // first means "the request may well have landed", the second describes
        // an announcement that is accepted and silently filtered. Neither says
        // anything about a read, so both are left pending for the call they are
        // about rather than being swallowed here.
        let mut s = self.state.lock().await;
        s.calls.push(Call::ListOriginated);
        if matches!(s.fault, Some(Fault::Unreachable)) {
            s.fault = None;
            return Err(BgpError::Unreachable("mock: injected".into()));
        }
        let mut v: Vec<_> = s.originated.keys().cloned().collect();
        v.sort();
        Ok(v)
    }
}

impl RibObserver for MockSpeaker {
    async fn peers(&self) -> Result<Vec<PeerStatus>, BgpError> {
        let mut s = self.state.lock().await;
        s.calls.push(Call::Peers);
        Ok(s.peers.clone())
    }

    async fn advertised(&self, peer: &str, prefix: IpNet) -> Result<Advertisement, BgpError> {
        let mut s = self.state.lock().await;
        s.calls.push(Call::Advertised {
            peer: peer.to_string(),
            prefix,
        });

        let Some(status) = s.peers.iter().find(|p| p.name == peer) else {
            return Ok(Advertisement::Unknown {
                reason: UnknownReason::NotSupported,
            });
        };
        if status.state != SessionState::Established {
            return Ok(Advertisement::Unknown {
                reason: UnknownReason::SessionDown,
            });
        }
        let epoch = status.epoch;

        if s.swallowed.iter().any(|k| k.prefix == prefix) {
            return Ok(Advertisement::Absent);
        }

        let held = s
            .originated
            .iter()
            .any(|(k, req)| k.prefix == prefix && req.peers.iter().any(|p| p == peer));

        Ok(if held {
            Advertisement::Advertised {
                fidelity: Fidelity::Synthetic,
                peer_epoch: epoch,
            }
        } else {
            Advertisement::Absent
        })
    }

    /// The mock establishes nothing, and says so. A quorum requiring real
    /// evidence will not be satisfied by it — which is correct, and is why
    /// `observe` mode can never be mistaken for a working diversion.
    fn max_fidelity(&self) -> Fidelity {
        Fidelity::Synthetic
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filterframe_common::config::Tier;

    fn key(prefix: &str) -> PathKey {
        PathKey {
            prefix: prefix.parse().unwrap(),
            tier: Tier::Rtbh,
        }
    }

    fn req(prefix: &str, peers: &[&str]) -> OriginateRequest {
        OriginateRequest {
            key: key(prefix),
            peers: peers.iter().map(|s| (*s).to_string()).collect(),
            communities: vec![],
            next_hop: None,
        }
    }

    async fn speaker() -> MockSpeaker {
        MockSpeaker::new()
            .with_peers(&[("t1", "203.0.113.1"), ("t2", "203.0.113.2")])
            .await
    }

    #[tokio::test]
    async fn originate_then_advertised() {
        let s = speaker().await;
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();

        let a = s
            .advertised("t1", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();
        assert!(a.counts(Fidelity::Synthetic));

        // Not offered to t2, so not advertised there.
        let b = s
            .advertised("t2", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(b, Advertisement::Absent);
    }

    /// Idempotency is what lets recovery re-assert desired state without
    /// checking first.
    #[tokio::test]
    async fn originate_and_withdraw_are_idempotent() {
        let s = speaker().await;
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        assert_eq!(s.originated().await.len(), 1);

        let _ = s.withdraw(&key("198.51.100.5/32")).await.unwrap();
        let _ = s.withdraw(&key("198.51.100.5/32")).await.unwrap();
        assert!(s.originated().await.is_empty());
    }

    #[tokio::test]
    async fn calls_are_recorded_in_order() {
        let s = speaker().await;
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        let _ = s.withdraw(&key("198.51.100.5/32")).await.unwrap();
        assert_eq!(
            s.mutating_calls().await,
            vec![
                Call::Originate(key("198.51.100.5/32")),
                Call::Withdraw(key("198.51.100.5/32")),
            ]
        );
    }

    /// An unknown outcome must leave the path in place, because it may well
    /// have landed. A caller that assumed failure would originate it twice.
    #[tokio::test]
    async fn an_unknown_outcome_still_records_the_path() {
        let s = speaker().await;
        s.inject(Fault::Unknown).await;
        let e = s
            .originate(&req("198.51.100.5/32", &["t1"]))
            .await
            .unwrap_err();
        assert!(matches!(e, BgpError::Unknown(_)));
        assert_eq!(s.originated().await.len(), 1, "the path may have landed");
    }

    #[tokio::test]
    async fn an_unreachable_speaker_records_nothing() {
        let s = speaker().await;
        s.inject(Fault::Unreachable).await;
        assert!(s.originate(&req("198.51.100.5/32", &["t1"])).await.is_err());
        assert!(s.originated().await.is_empty());
    }

    /// What a silently-filtered announcement looks like: accepted, and never
    /// visible in anyone's adjacency.
    #[tokio::test]
    async fn a_swallowed_path_is_never_advertised() {
        let s = speaker().await;
        s.inject(Fault::AcceptButNeverAdvertise).await;
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        let a = s
            .advertised("t1", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(a, Advertisement::Absent);
    }

    #[tokio::test]
    async fn a_down_session_yields_unknown_not_absent() {
        let s = speaker().await;
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        s.set_session_state("t1", SessionState::Idle).await;
        let a = s
            .advertised("t1", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();
        assert!(
            matches!(a, Advertisement::Unknown { .. }),
            "a route we cannot see because the session is down is not a route that is gone"
        );
    }

    /// The epoch is what makes a confirmation invalidatable.
    #[tokio::test]
    async fn a_flap_bumps_the_epoch() {
        let s = speaker().await;
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        let before = s
            .advertised("t1", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();

        s.flap("t1").await;
        let after = s
            .advertised("t1", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();

        let epoch = |a: &Advertisement| match a {
            Advertisement::Advertised { peer_epoch, .. } => *peer_epoch,
            other => panic!("expected advertised, got {other:?}"),
        };
        assert_ne!(epoch(&before), epoch(&after));
    }

    /// The mock establishes nothing and must not claim otherwise, or observe
    /// mode could be mistaken for a working diversion.
    #[tokio::test]
    async fn the_mock_admits_it_proves_nothing() {
        let s = speaker().await;
        assert_eq!(s.max_fidelity(), Fidelity::Synthetic);
        let _ = s.originate(&req("198.51.100.5/32", &["t1"])).await.unwrap();
        let a = s
            .advertised("t1", "198.51.100.5/32".parse().unwrap())
            .await
            .unwrap();
        assert!(!a.counts(Fidelity::PolicyEligible));
    }
}
