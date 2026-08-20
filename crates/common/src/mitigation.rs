//! What the policy engine says is happening, and the type that stops us acting
//! on a guess.
//!
//! # The invariant, in the type system
//!
//! filterframe's most important safety property is that **an unreachable policy
//! engine must never cause a teardown**. "prefixd is down" and "there are no
//! active mitigations" look identical to a naive client — both produce an empty
//! list — and treating the first as the second withdraws protection during
//! exactly the kind of event that makes a policy engine unreachable.
//!
//! Rather than defend that with review discipline, [`MitigationView`] has two
//! variants and the stale one **carries no list at all**. There is nothing to
//! iterate, nothing to diff against, and no way to compute a desired state from
//! it. A function that derives desired state takes the fresh variant, so
//! "unreachable causes a teardown" is a type error rather than a code-review
//! finding.
//!
//! # Forward compatibility is a safety property here
//!
//! Attack vectors and action types are open sets: the policy engine will add
//! values filterframe has never heard of. Deserialising an unknown value as an
//! error would take the *whole view* stale — meaning an upgrade to the policy
//! engine would blind filterframe, which is the failure this module exists to
//! prevent. So unknown values are preserved as-is and fall through to the
//! default rule instead.

use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// How a mitigation is being applied, as the policy engine sees it.
///
/// Not a closed set: `Other` keeps an unrecognised value usable as a match
/// target for a tier rule rather than failing the poll that carried it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionType {
    /// The engine chose to rate-limit rather than drop.
    Police,
    /// The engine chose to drop outright. The strongest size signal available
    /// without a rate sample, because it means policing was judged insufficient.
    Discard,
    #[serde(untagged)]
    Other(String),
}

impl ActionType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Police => "police",
            Self::Discard => "discard",
            Self::Other(s) => s,
        }
    }
}

impl fmt::Display for ActionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of a mitigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MitigationStatus {
    Pending,
    Active,
    Escalated,
    Expired,
    Withdrawn,
    Rejected,
    #[serde(untagged)]
    Other(String),
}

impl MitigationStatus {
    /// Whether this status means the policy engine still wants the mitigation
    /// in force.
    ///
    /// An unrecognised status counts as **not** active. A new status the engine
    /// invents is more likely to be a terminal one than a live one, and
    /// guessing wrong in the other direction would keep a blackhole standing
    /// for a mitigation that had ended.
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Pending | Self::Active | Self::Escalated)
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Escalated => "escalated",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::Rejected => "rejected",
            Self::Other(s) => s,
        }
    }
}

/// One mitigation, reduced to what filterframe actually acts on.
///
/// Deliberately narrower than the wire record. Fields the daemon does not use
/// are not carried, so that nothing can quietly start depending on them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Mitigation {
    pub id: String,
    pub victim: IpAddr,
    pub status: MitigationStatus,
    pub action: ActionType,
    pub vector: String,
    pub customer: Option<String>,
    pub pop: Option<String>,
    pub acknowledged: bool,
    /// How long the mitigation has existed, per the policy engine's clock,
    /// corrected for skew by the client that built this.
    pub age: Duration,
    /// How long until the engine's own expiry, if it has not already passed.
    pub ttl_remaining: Option<Duration>,
    /// Observed attack rate for this victim, in bits per second, when one has
    /// been sampled.
    ///
    /// Deliberately **not** taken from the mitigation record. The engine's
    /// `rate_bps` field is the policer rate its playbook chose — a policy
    /// output, not a measurement — and it is null for a discard action, which
    /// is to say null exactly when the attack is largest. Using it as a size
    /// proxy is backwards.
    ///
    /// `None` means no sample, and a rule with a rate condition must not fire
    /// on it. That is what keeps "large *and* persistent" from degrading into
    /// "persistent".
    pub bps: Option<u64>,
}

/// Why a view could not be refreshed.
///
/// Each variant is a distinct operator story, which is why they are not one
/// string: `Unauthorized` means a token or an auth-mode mismatch and is fixable
/// in seconds once named, where `RateLimited` means backing off and
/// `Malformed` means the thing on the other end is not what we think it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "reason", content = "detail")]
pub enum StaleReason {
    /// No response: connection refused, DNS failure, timeout.
    Unreachable(String),
    /// HTTP 429. The bucket is shared with everything else talking to the
    /// engine, so backing off hard matters.
    RateLimited { retry_after: Option<Duration> },
    /// HTTP 401 or 403.
    Unauthorized(String),
    /// A response arrived and was not what the contract promises.
    Malformed(String),
    /// Pagination did not terminate sensibly. Treated as stale rather than as a
    /// short list, because a truncated page set is indistinguishable from a
    /// world where those mitigations ended.
    Pagination(String),
    /// The list went from non-empty to empty and has not yet been believed.
    /// A status typo, a database hiccup and an auth-mode change all produce
    /// "zero rows, HTTP 200", so an empty result is confirmed before it is
    /// acted on.
    UnconfirmedEmpty { seen: u32, needed: u32 },
}

impl fmt::Display for StaleReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(d) => write!(f, "unreachable: {d}"),
            Self::RateLimited { retry_after } => match retry_after {
                Some(d) => write!(f, "rate limited, retry after {}s", d.as_secs()),
                None => write!(f, "rate limited"),
            },
            Self::Unauthorized(d) => write!(f, "unauthorized: {d}"),
            Self::Malformed(d) => write!(f, "malformed response: {d}"),
            Self::Pagination(d) => write!(f, "pagination: {d}"),
            Self::UnconfirmedEmpty { seen, needed } => {
                write!(f, "empty result not yet confirmed ({seen}/{needed})")
            }
        }
    }
}

/// What filterframe currently knows about active mitigations.
///
/// **`Stale` deliberately carries no mitigation list.** That is the whole
/// point: desired state can only be derived from `Fresh`, so there is no
/// expression that computes a teardown from a failed poll. See the module
/// docstring.
#[derive(Debug, Clone)]
pub enum MitigationView {
    Fresh(Vec<Mitigation>),
    Stale {
        /// When the last successful poll completed. Monotonic — never the wall
        /// clock, which can step backwards and make a hold look expired.
        last_fresh_at: Option<Instant>,
        why: StaleReason,
    },
}

impl MitigationView {
    /// The mitigations, if and only if this view is fresh.
    ///
    /// The only way to get at the list. Callers that need it must handle the
    /// stale case explicitly, which is the intended friction.
    pub fn fresh(&self) -> Option<&[Mitigation]> {
        match self {
            Self::Fresh(m) => Some(m),
            Self::Stale { .. } => None,
        }
    }

    pub fn is_fresh(&self) -> bool {
        matches!(self, Self::Fresh(_))
    }

    /// How long this view has been stale, for the metric operators alert on.
    pub fn stale_for(&self, now: Instant) -> Option<Duration> {
        match self {
            Self::Fresh(_) => None,
            Self::Stale { last_fresh_at, .. } => {
                Some(last_fresh_at.map_or(Duration::MAX, |t| now.saturating_duration_since(t)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The type-level invariant. If this ever compiles differently — if `Stale`
    /// grows a list, or a helper hands one out — the safety argument is gone.
    #[test]
    fn a_stale_view_offers_no_mitigations_to_act_on() {
        let v = MitigationView::Stale {
            last_fresh_at: None,
            why: StaleReason::Unreachable("connection refused".into()),
        };
        assert!(v.fresh().is_none());
        assert!(!v.is_fresh());
    }

    #[test]
    fn a_fresh_view_hands_out_its_list() {
        let v = MitigationView::Fresh(vec![]);
        assert_eq!(v.fresh().map(<[_]>::len), Some(0));
        assert!(v.is_fresh());
    }

    /// An empty *fresh* list is a real answer and must be distinguishable from
    /// a stale one — it is how a mitigation ends.
    #[test]
    fn an_empty_fresh_list_is_not_stale() {
        let v = MitigationView::Fresh(vec![]);
        assert!(v.is_fresh());
        assert!(v.stale_for(Instant::now()).is_none());
    }

    #[test]
    fn only_live_statuses_count_as_active() {
        for s in [
            MitigationStatus::Pending,
            MitigationStatus::Active,
            MitigationStatus::Escalated,
        ] {
            assert!(s.is_live(), "{s:?} should be live");
        }
        for s in [
            MitigationStatus::Expired,
            MitigationStatus::Withdrawn,
            MitigationStatus::Rejected,
        ] {
            assert!(!s.is_live(), "{s:?} should not be live");
        }
    }

    /// An unrecognised status is treated as not-live. Guessing the other way
    /// would hold a blackhole up for a mitigation that had already ended.
    #[test]
    fn an_unknown_status_is_not_live() {
        assert!(!MitigationStatus::Other("quarantined".into()).is_live());
    }

    /// Forward compatibility is a safety property: a policy engine that adds a
    /// vector or an action must not blind filterframe.
    #[test]
    fn unknown_action_types_survive_deserialization() {
        let a: ActionType = serde_json::from_str("\"carpet_bomb\"").unwrap();
        assert_eq!(a, ActionType::Other("carpet_bomb".into()));
        assert_eq!(a.as_str(), "carpet_bomb");
    }

    #[test]
    fn known_action_types_still_parse_as_themselves() {
        let a: ActionType = serde_json::from_str("\"discard\"").unwrap();
        assert_eq!(a, ActionType::Discard);
    }

    #[test]
    fn unknown_statuses_survive_deserialization() {
        let s: MitigationStatus = serde_json::from_str("\"quarantined\"").unwrap();
        assert_eq!(s, MitigationStatus::Other("quarantined".into()));
    }

    #[test]
    fn stale_reasons_render_something_an_operator_can_act_on() {
        let cases = [
            StaleReason::Unreachable("connection refused".into()),
            StaleReason::RateLimited {
                retry_after: Some(Duration::from_secs(30)),
            },
            StaleReason::Unauthorized("401".into()),
            StaleReason::Malformed("expected an object".into()),
            StaleReason::Pagination("has_more with no cursor".into()),
            StaleReason::UnconfirmedEmpty { seen: 1, needed: 3 },
        ];
        for c in cases {
            let s = c.to_string();
            assert!(!s.is_empty(), "{c:?} rendered empty");
        }
    }
}
