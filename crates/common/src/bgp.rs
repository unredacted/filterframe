//! What filterframe asks a BGP speaker to do, and — more importantly — what a
//! speaker is allowed to claim in return.
//!
//! No implementations live here. `common` stays dependency-light so that tier
//! modules can depend on it without inheriting a gRPC stack or a protocol
//! engine; the backends live in `filterframe-bgp`, and the CLI is the only
//! crate that knows which one is in use.
//!
//! # Sent is not confirmed
//!
//! BGP has no application-layer acknowledgement. There is no message a peer
//! sends back to say "I received and accepted your UPDATE", so no
//! implementation can honestly report one. Every confirmation is therefore
//! evidence of something *weaker*, and the difference matters because a divert
//! sequence withdraws a prefix from transit on the strength of it.
//!
//! Two mechanisms keep that honest:
//!
//! [`Submitted`] is `#[must_use]` and carries no verdict. A reviewer seeing
//! `let _ = speaker.originate(..)` followed by a transit withdrawal is looking
//! at a bug.
//!
//! [`Fidelity`] rides on every positive answer and says what was actually
//! established. A sidecar that computes adjacency on demand can attest that a
//! path is best and passes export policy — not that any bytes were written. An
//! in-process speaker can attest that bytes left the socket. Neither proves the
//! peer's BGP process acted on it. The type refuses to let a quorum count imply
//! more than the protocol affords.
//!
//! # Epochs
//!
//! A confirmation is valid only within one session. If a session flaps between
//! confirming a path and acting on that confirmation, the confirmation is
//! void — the peer that acknowledged it is not the peer we are now talking to.
//! [`PeerStatus::epoch`] is a monotonic flap counter, snapshotted before a
//! confirmation and re-checked after, and that comparison is the entire defence
//! against acting on a stale one.

use std::fmt;
use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{Community, Tier};

/// A peer, by its configured name.
///
/// Names rather than addresses throughout: an address is an implementation
/// detail of a peer, and every log line, metric label and status row an
/// operator reads is written in terms of the name they chose.
pub type PeerName = String;

/// Identifies a path filterframe originated, stably across restarts.
///
/// Deliberately **not** keyed on anything the server assigns. A sidecar's own
/// path identifier does not survive that sidecar restarting, so keying on it
/// would leave a restarted daemon unable to recognise or withdraw its own work.
/// Prefix plus tier is derivable from configuration and the mitigation set
/// alone, which is what makes recovery possible at all.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PathKey {
    pub prefix: IpNet,
    pub tier: Tier,
}

impl fmt::Display for PathKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.tier.as_str(), self.prefix)
    }
}

/// A request to originate a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OriginateRequest {
    pub key: PathKey,
    /// Peers this path is offered to. Resolved from the tier's `allow-tier`
    /// declarations, so a path can never reach a peer the operator did not
    /// authorise for that tier.
    pub peers: Vec<PeerName>,
    /// Communities to attach, already resolved per peer at the call site.
    pub communities: Vec<Community>,
    pub next_hop: Option<IpAddr>,
}

/// The result of asking a speaker to originate or withdraw.
///
/// Carries **no** confirmation, on purpose. It records that the request was
/// accepted for processing and nothing more; whether the path reached a peer is
/// a separate question with a separate answer, and conflating them is how a
/// transit withdrawal happens on the strength of a local function call.
#[must_use = "Submitted is not confirmation — verify with RibObserver::advertised before acting on it"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submitted {
    pub key: PathKey,
    pub at: Instant,
}

/// What a positive advertisement verdict actually establishes.
///
/// Ordered weakest to strongest, and `Ord` so a caller can require a minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fidelity {
    /// Nothing was established. Only a mock produces this.
    Synthetic,
    /// The path is best for this peer and passes its export policy, computed on
    /// demand. It does **not** establish that an UPDATE was ever written: a
    /// sidecar that derives adjacency per query has no record of transmission
    /// to consult.
    PolicyEligible,
    /// The bytes for this UPDATE were written to the peer's socket, and the
    /// session has stayed established since with no notification.
    Written,
    /// As `Written`, and the peer's TCP stack acknowledged every byte.
    ///
    /// The strongest evidence available, and still not proof the peer's BGP
    /// process acted on it. Say so wherever this is surfaced.
    Flushed,
}

/// Why a path is not being advertised to a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuppressReason {
    /// The peer's export policy rejects it. Waiting will not help, which is the
    /// whole reason this is distinct from `Absent`.
    PolicyFiltered,
    /// A prefix limit toward this peer is already reached.
    LimitReached,
    /// The address family is not negotiated on this session.
    FamilyNotNegotiated,
}

/// Why an advertisement verdict could not be determined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnknownReason {
    SessionDown,
    /// The session came up too recently to have sent anything yet. Counting it
    /// would let a session established milliseconds ago satisfy a quorum.
    SessionTooYoung,
    QueryFailed(String),
    NotSupported,
}

/// What a speaker can say about one path toward one peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "verdict")]
pub enum Advertisement {
    Advertised {
        fidelity: Fidelity,
        /// The session epoch this verdict belongs to. A verdict is void if the
        /// session flaps before it is acted on.
        peer_epoch: u64,
    },
    Suppressed {
        reason: SuppressReason,
    },
    Absent,
    /// Never counts toward a quorum. An unanswerable question is not a "no",
    /// and it is certainly not a "yes".
    Unknown {
        reason: UnknownReason,
    },
}

impl Advertisement {
    /// Whether this counts toward a quorum at the required strength.
    pub fn counts(&self, min_fidelity: Fidelity) -> bool {
        matches!(self, Self::Advertised { fidelity, .. } if *fidelity >= min_fidelity)
    }

    /// Whether waiting longer could change this answer.
    ///
    /// `Suppressed` is settled — an export policy is not going to relent — so a
    /// confirmation loop can fail fast instead of burning its deadline.
    pub fn could_still_change(&self) -> bool {
        matches!(self, Self::Absent | Self::Unknown { .. })
    }
}

/// BGP finite state machine states, as far as filterframe cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionState {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connect => "connect",
            Self::Active => "active",
            Self::OpenSent => "open-sent",
            Self::OpenConfirm => "open-confirm",
            Self::Established => "established",
        }
    }
}

/// A peer's current condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerStatus {
    pub name: PeerName,
    pub address: IpAddr,
    pub state: SessionState,
    /// Monotonic flap counter. Liveness and epoch must be read as one
    /// observation: a peer that is established *now* but has flapped since a
    /// confirmation was taken is not the peer that confirmed anything.
    pub epoch: u64,
    /// How long the session has been established, for the too-young check.
    pub established_for: Option<std::time::Duration>,
}

/// Why a speaker operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BgpError {
    /// The speaker is not reachable. Withdrawals retry through this forever;
    /// originations retry to a deadline and then report the outcome as unknown.
    #[error("speaker unreachable: {0}")]
    Unreachable(String),

    /// The request was rejected in a way that retrying cannot fix — a malformed
    /// attribute, an unconfigured peer. Retrying hides a bug.
    #[error("rejected: {0}")]
    Rejected(String),

    /// The call did not complete in time, or was cancelled.
    ///
    /// **Not a failure.** A cancelled origination may well have reached the
    /// speaker, so the caller must re-verify rather than assume nothing
    /// happened. Treating this as "did not send" is how a path gets originated
    /// twice, or a withdrawal gets skipped.
    #[error("outcome unknown: {0}")]
    Unknown(String),
}

/// Originates and withdraws paths.
///
/// Separate from [`RibObserver`] so the fast tier, which announces and
/// withdraws and never needs a quorum, can take the narrower type — its blast
/// radius is then provable from the signature.
pub trait RouteOriginator: Send + Sync {
    /// Announce a path. Idempotent: re-originating an identical request is a
    /// no-op at the backend, which is what lets recovery re-assert desired
    /// state unconditionally.
    fn originate(
        &self,
        req: &OriginateRequest,
    ) -> impl std::future::Future<Output = Result<Submitted, BgpError>> + Send;

    /// Withdraw a path. Idempotent: withdrawing an absent path succeeds.
    fn withdraw(
        &self,
        key: &PathKey,
    ) -> impl std::future::Future<Output = Result<Submitted, BgpError>> + Send;

    /// Every path this speaker currently believes filterframe originated.
    ///
    /// Used at startup to adopt work a previous incarnation left behind.
    fn list_originated(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<PathKey>, BgpError>> + Send;
}

/// Reports what a speaker is actually advertising.
pub trait RibObserver: Send + Sync {
    fn peers(&self) -> impl std::future::Future<Output = Result<Vec<PeerStatus>, BgpError>> + Send;

    /// What is being advertised for `prefix` toward `peer`.
    fn advertised(
        &self,
        peer: &str,
        prefix: IpNet,
    ) -> impl std::future::Future<Output = Result<Advertisement, BgpError>> + Send;

    /// The strongest fidelity this backend can ever report.
    ///
    /// Surfaced in `status` and the runbook so an operator knows what a quorum
    /// on this deployment actually means.
    fn max_fidelity(&self) -> Fidelity;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(f: Fidelity) -> Advertisement {
        Advertisement::Advertised {
            fidelity: f,
            peer_epoch: 1,
        }
    }

    #[test]
    fn fidelity_is_ordered_weakest_to_strongest() {
        assert!(Fidelity::Synthetic < Fidelity::PolicyEligible);
        assert!(Fidelity::PolicyEligible < Fidelity::Written);
        assert!(Fidelity::Written < Fidelity::Flushed);
    }

    /// A caller requiring real evidence must not be satisfied by a weaker
    /// backend quietly reporting success.
    #[test]
    fn a_weaker_fidelity_does_not_satisfy_a_stronger_requirement() {
        assert!(!adv(Fidelity::PolicyEligible).counts(Fidelity::Written));
        assert!(adv(Fidelity::Written).counts(Fidelity::Written));
        assert!(adv(Fidelity::Flushed).counts(Fidelity::Written));
    }

    /// The rule the whole confirmation design rests on: an unanswerable
    /// question is never a yes.
    #[test]
    fn unknown_never_counts_toward_a_quorum() {
        for reason in [
            UnknownReason::SessionDown,
            UnknownReason::SessionTooYoung,
            UnknownReason::QueryFailed("timeout".into()),
            UnknownReason::NotSupported,
        ] {
            let a = Advertisement::Unknown { reason };
            assert!(!a.counts(Fidelity::Synthetic), "{a:?} must not count");
        }
    }

    #[test]
    fn absent_and_suppressed_never_count() {
        assert!(!Advertisement::Absent.counts(Fidelity::Synthetic));
        assert!(
            !Advertisement::Suppressed {
                reason: SuppressReason::PolicyFiltered
            }
            .counts(Fidelity::Synthetic)
        );
    }

    /// Suppressed is settled, so a confirmation loop can fail fast rather than
    /// burning a 45-second deadline waiting for an export policy to relent.
    #[test]
    fn only_unsettled_verdicts_are_worth_waiting_on() {
        assert!(Advertisement::Absent.could_still_change());
        assert!(
            Advertisement::Unknown {
                reason: UnknownReason::SessionDown
            }
            .could_still_change()
        );
        assert!(
            !Advertisement::Suppressed {
                reason: SuppressReason::PolicyFiltered
            }
            .could_still_change()
        );
        assert!(!adv(Fidelity::Written).could_still_change());
    }

    #[test]
    fn path_keys_render_readably() {
        let k = PathKey {
            prefix: "198.51.100.5/32".parse().unwrap(),
            tier: Tier::Rtbh,
        };
        assert_eq!(k.to_string(), "rtbh:198.51.100.5/32");
    }
}
