//! Remotely triggered blackholing: the fast tier.
//!
//! Announce a host route carrying a blackhole community, and the attack is
//! dropped upstream before it reaches the edge. Seconds to take effect, at the
//! cost of the victim address — which is the right trade for a short sharp
//! attack, and the only response that works at all when the local pipe is
//! already the bottleneck.
//!
//! Everything in this module exists because RTBH is *easy to get catastrophically
//! wrong*. It is one announcement away from dropping a customer's traffic on
//! purpose, so the guards refuse rather than clamp, and the damping refuses
//! churn rather than tracking it.
//!
//! # Asymmetry
//!
//! Announcements are immediate. Withdrawals dwell.
//!
//! That asymmetry is deliberate and is the single most important behaviour
//! here. The fast tier has to be fast in the direction that protects, and slow
//! in the direction that exposes: a detector oscillating around its threshold
//! must not oscillate a BGP announcement at every transit it touches, but it
//! also must not wait for a dwell timer before dropping an attack.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use filterframe_common::bgp::PathKey;
use filterframe_common::config::{ModuleSection, Tier, parse_duration};
use filterframe_common::module::{
    Refusal, TierModule, TierOutcome, directive, directives, reject_unknown,
};
use filterframe_common::plan::Engagement;
use ipnet::IpNet;

/// Directives this module accepts. Anything else fails at load.
const KNOWN: &[&str] = &[
    "max-prefix-length",
    "max-prefix-length6",
    "max-active",
    "never-blackhole",
    "withdraw-hold",
    "max-lifetime",
];

/// Host routes only, by default.
///
/// Blackholing anything shorter drops the attack and every other address in the
/// prefix together. Most upstreams reject a short blackhole anyway, but
/// "usually rejected upstream" is not a guard — it is a hope about somebody
/// else's configuration.
const DEFAULT_MAX_PREFIX_LEN_V4: u8 = 32;
const DEFAULT_MAX_PREFIX_LEN_V6: u8 = 128;

/// Ceiling on simultaneously announced blackholes.
///
/// The failure this exists for is a runaway detector. Sixty-four is far more
/// than any real incident on one node and far less than the number that would
/// worry a transit's prefix limit.
const DEFAULT_MAX_ACTIVE: usize = 64;

/// Dwell before withdrawing a blackhole the policy engine has dropped.
///
/// Thirty seconds is longer than the flap period of a detector sitting on its
/// threshold, and short enough that a genuinely finished attack releases the
/// address promptly.
const DEFAULT_WITHDRAW_HOLD: Duration = Duration::from_secs(30);

/// How long a blackhole may stand without the policy engine re-confirming it.
///
/// The backstop for `on-policy-loss hold`: the engine going away must not mean
/// an address stays dark forever. Thirty minutes is long enough to survive an
/// engine outage and short enough that a forgotten blackhole surfaces within a
/// shift.
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(1800);

/// Whether two prefixes cover any address in common.
///
/// Two prefixes of the same family overlap exactly when one contains the
/// other's network address, so this is symmetric by construction rather than by
/// the caller remembering to test both ways. Different families never overlap,
/// which `IpNet::contains` already reports as false.
fn overlaps(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

#[derive(Debug, Clone)]
struct Held {
    /// When this engagement was first announced. Monotonic, and used only for
    /// reporting how long something has been up.
    since: Instant,
    /// The last time the policy engine confirmed it wanted this.
    ///
    /// `max-lifetime` measures from here, not from `since`. The ceiling exists
    /// to stop an *unconfirmed* engagement standing forever, so a mitigation
    /// the engine keeps re-confirming must never trip it — measuring from
    /// `since` would expire a live mitigation and re-announce it in the same
    /// tick, which is churn wearing a safety guard's clothes.
    last_demanded: Instant,
    /// When it stopped being demanded, if it has.
    undemanded_since: Option<Instant>,
}

/// The fast tier.
pub struct RtbhModule {
    max_prefix_len_v4: u8,
    max_prefix_len_v6: u8,
    max_active: usize,
    never: Vec<IpNet>,
    withdraw_hold: Duration,
    max_lifetime: Duration,
    held: HashMap<PathKey, Held>,
}

impl Default for RtbhModule {
    fn default() -> Self {
        Self {
            max_prefix_len_v4: DEFAULT_MAX_PREFIX_LEN_V4,
            max_prefix_len_v6: DEFAULT_MAX_PREFIX_LEN_V6,
            max_active: DEFAULT_MAX_ACTIVE,
            never: Vec::new(),
            withdraw_hold: DEFAULT_WITHDRAW_HOLD,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            held: HashMap::new(),
        }
    }
}

impl RtbhModule {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an operator has forbidden this prefix outright.
    ///
    /// Overlap in **either** direction is a refusal. Asking only whether the
    /// never-entry contains the engagement missed the case that matters most: a
    /// covering announcement blackholes every address inside it, so with
    /// `max-prefix-length` relaxed below /32 a `never-blackhole 198.51.100.1/32`
    /// entry did not stop a blackhole of 198.51.100.0/24 — the guard an operator
    /// reaches for during a mistaken mitigation silently did nothing.
    fn is_protected(&self, prefix: IpNet) -> Option<IpNet> {
        self.never.iter().find(|n| overlaps(**n, prefix)).copied()
    }

    fn prefix_floor(&self, prefix: IpNet) -> u8 {
        match prefix {
            IpNet::V4(_) => self.max_prefix_len_v4,
            IpNet::V6(_) => self.max_prefix_len_v6,
        }
    }

    /// Guards that refuse an engagement outright, in the order they apply.
    fn guard(&self, key: &PathKey) -> Option<Refusal> {
        let floor = self.prefix_floor(key.prefix);
        if key.prefix.prefix_len() < floor {
            return Some(Refusal::PrefixTooShort {
                got: key.prefix.prefix_len(),
                floor,
            });
        }
        if let Some(n) = self.is_protected(key.prefix) {
            return Some(Refusal::Protected(n.to_string()));
        }
        None
    }
}

impl RtbhModule {
    /// Drop anything unconfirmed for longer than the ceiling.
    ///
    /// Shared by the normal path and the hold-only one, because the ceiling is
    /// the *only* rule that must keep running while the policy engine is
    /// unreachable: it is what stops an outage there becoming an address that
    /// stays dark indefinitely.
    fn expire(&mut self, now: Instant) -> Vec<(PathKey, Refusal)> {
        let stale: Vec<PathKey> = self
            .held
            .iter()
            .filter(|(_, h)| now.saturating_duration_since(h.last_demanded) > self.max_lifetime)
            .map(|(k, _)| k.clone())
            .collect();

        stale
            .into_iter()
            .map(|key| {
                let held = self.held.remove(&key).expect("just listed");
                (
                    key,
                    Refusal::Expired {
                        held_secs: now.saturating_duration_since(held.since).as_secs(),
                        ceiling_secs: self.max_lifetime.as_secs(),
                    },
                )
            })
            .collect()
    }

    /// Everything currently held, for `status`.
    pub fn held_for_status(&self, now: Instant) -> Vec<(PathKey, u64)> {
        let mut v: Vec<_> = self
            .held
            .iter()
            .map(|(k, h)| (k.clone(), now.saturating_duration_since(h.since).as_secs()))
            .collect();
        v.sort();
        v
    }
}

impl TierModule for RtbhModule {
    fn tier(&self) -> Tier {
        Tier::Rtbh
    }

    fn adopt(&mut self, existing: Box<dyn Iterator<Item = PathKey> + '_>, now: Instant) {
        for key in existing {
            if key.tier == Tier::Rtbh {
                self.held.entry(key).or_insert(Held {
                    since: now,
                    last_demanded: now,
                    undemanded_since: None,
                });
            }
        }
    }

    /// Applies the ceiling and **nothing else**.
    ///
    /// In particular it never marks anything undemanded, because "I cannot see
    /// the demand" is not "the demand is gone" — treating it as such is the
    /// exact failure the whole design exists to prevent.
    fn hold_only(&mut self, now: Instant) -> TierOutcome {
        let mut outcome = TierOutcome {
            refused: self.expire(now),
            ..Default::default()
        };
        for key in self.held.keys() {
            outcome.effective.insert(key.clone());
        }
        outcome
    }

    fn configure(&mut self, section: &ModuleSection) -> Result<(), String> {
        reject_unknown(section, KNOWN)?;

        if let Some((v, line)) = directive(section, "max-prefix-length") {
            self.max_prefix_len_v4 = v
                .parse()
                .map_err(|_| format!("line {line}: `max-prefix-length` must be 0-32"))?;
            if self.max_prefix_len_v4 > 32 {
                return Err(format!("line {line}: `max-prefix-length` must be 0-32"));
            }
        }
        if let Some((v, line)) = directive(section, "max-prefix-length6") {
            self.max_prefix_len_v6 = v
                .parse()
                .map_err(|_| format!("line {line}: `max-prefix-length6` must be 0-128"))?;
            if self.max_prefix_len_v6 > 128 {
                return Err(format!("line {line}: `max-prefix-length6` must be 0-128"));
            }
        }
        if let Some((v, line)) = directive(section, "max-active") {
            self.max_active = v
                .parse()
                .map_err(|_| format!("line {line}: `max-active` must be a positive number"))?;
            if self.max_active == 0 {
                return Err(format!(
                    "line {line}: `max-active 0` would refuse every mitigation; \
                     remove the rtbh module instead if that is what you want"
                ));
            }
        }
        for (v, line) in directives(section, "never-blackhole") {
            self.never.push(
                v.parse::<IpNet>()
                    .map_err(|e| format!("line {line}: `never-blackhole`: {e}"))?,
            );
        }
        if let Some((v, line)) = directive(section, "withdraw-hold") {
            self.withdraw_hold =
                parse_duration(v).map_err(|e| format!("line {line}: `withdraw-hold`: {e}"))?;
        }
        if let Some((v, line)) = directive(section, "max-lifetime") {
            self.max_lifetime =
                parse_duration(v).map_err(|e| format!("line {line}: `max-lifetime`: {e}"))?;
        }
        // Checked unconditionally, after both directives have been parsed.
        // Nesting it inside the `max-lifetime` branch meant raising only
        // `withdraw-hold` past the 30m default slipped through, and every
        // undemanded engagement then tripped the ceiling before its dwell could
        // release it — churn wearing a safety guard's clothes.
        if self.max_lifetime <= self.withdraw_hold {
            let line = directive(section, "max-lifetime")
                .or_else(|| directive(section, "withdraw-hold"))
                .map_or(section.line, |(_, l)| l);
            return Err(format!(
                "line {line}: `max-lifetime` ({}s) must exceed `withdraw-hold` ({}s), or an \
                 engagement would expire before it could ever be released cleanly",
                self.max_lifetime.as_secs(),
                self.withdraw_hold.as_secs()
            ));
        }
        Ok(())
    }

    fn refine(&mut self, desired: &[Engagement], now: Instant) -> TierOutcome {
        let mut outcome = TierOutcome::default();

        let wanted: BTreeSet<PathKey> = desired
            .iter()
            .filter(|e| e.tier == Tier::Rtbh)
            .map(|e| PathKey {
                prefix: e.prefix,
                tier: e.tier,
            })
            .collect();

        // Mark anything no longer demanded, and clear the mark on anything that
        // came back. A single-tick dropout must therefore cost nothing at all.
        for (key, held) in self.held.iter_mut() {
            if wanted.contains(key) {
                // Reaching `refine` at all means the view was fresh, so seeing a
                // key here is the policy engine re-confirming it.
                held.last_demanded = now;
                held.undemanded_since = None;
            } else if held.undemanded_since.is_none() {
                held.undemanded_since = Some(now);
            }
        }

        // Expire anything held past its ceiling, demanded or not. This is what
        // stops a policy engine that is merely unreachable from leaving an
        // address dark indefinitely.
        outcome.refused.extend(self.expire(now));

        // Release anything whose dwell has run out.
        let released: Vec<PathKey> = self
            .held
            .iter()
            .filter_map(|(k, h)| {
                h.undemanded_since
                    .filter(|t| now.saturating_duration_since(*t) >= self.withdraw_hold)
                    .map(|_| k.clone())
            })
            .collect();
        for key in released {
            self.held.remove(&key);
        }

        // Admit new work, guard by guard.
        for key in &wanted {
            if self.held.contains_key(key) {
                continue;
            }
            if let Some(refusal) = self.guard(key) {
                outcome.refused.push((key.clone(), refusal));
                continue;
            }
            // Capacity is checked against what is *actually* held, so
            // engagements sitting out a dwell still occupy a slot — they are
            // still announced, and a cap that ignored them would overshoot.
            if self.held.len() >= self.max_active {
                outcome.refused.push((
                    key.clone(),
                    Refusal::AtCapacity {
                        cap: self.max_active,
                    },
                ));
                continue;
            }
            self.held.insert(
                key.clone(),
                Held {
                    since: now,
                    last_demanded: now,
                    undemanded_since: None,
                },
            );
        }

        for (key, held) in &self.held {
            outcome.effective.insert(key.clone());
            if let Some(t) = held.undemanded_since {
                let elapsed = now.saturating_duration_since(t);
                outcome.dwelling.push((
                    key.clone(),
                    self.withdraw_hold.saturating_sub(elapsed).as_secs(),
                ));
            }
        }
        outcome.dwelling.sort();
        outcome.refused.sort_by(|a, b| a.0.cmp(&b.0));

        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filterframe_common::config::RawDirective;
    use std::collections::BTreeSet;

    fn key(prefix: &str) -> PathKey {
        PathKey {
            prefix: prefix.parse().unwrap(),
            tier: Tier::Rtbh,
        }
    }

    fn want(prefixes: &[&str]) -> Vec<Engagement> {
        prefixes
            .iter()
            .map(|p| Engagement {
                tier: Tier::Rtbh,
                prefix: p.parse().unwrap(),
                demands: BTreeSet::from(["m1".to_string()]),
            })
            .collect()
    }

    fn section(pairs: &[(&str, &str)]) -> ModuleSection {
        ModuleSection {
            name: "rtbh".into(),
            directives: pairs
                .iter()
                .enumerate()
                .map(|(i, (k, v))| RawDirective {
                    key: (*k).to_string(),
                    args: vec![(*v).to_string()],
                    line: i + 1,
                })
                .collect(),
            line: 0,
        }
    }

    fn module(pairs: &[(&str, &str)]) -> RtbhModule {
        let mut m = RtbhModule::new();
        m.configure(&section(pairs))
            .expect("test config must apply");
        m
    }

    // -- guards --------------------------------------------------------------

    /// Blackholing an aggregate drops the attack and the customer together.
    #[test]
    fn a_prefix_shorter_than_a_host_route_is_refused() {
        let mut m = module(&[]);
        let out = m.refine(&want(&["198.51.100.0/24"]), Instant::now());
        assert!(out.effective.is_empty());
        assert!(matches!(
            out.refused[0].1,
            Refusal::PrefixTooShort { got: 24, floor: 32 }
        ));
    }

    #[test]
    fn ipv6_uses_its_own_floor() {
        let mut m = module(&[]);
        let out = m.refine(&want(&["2001:db8::/48"]), Instant::now());
        assert!(matches!(
            out.refused[0].1,
            Refusal::PrefixTooShort { floor: 128, .. }
        ));

        let out = m.refine(&want(&["2001:db8::1/128"]), Instant::now());
        assert_eq!(out.effective.len(), 1, "a v6 host route is fine");
    }

    /// The fastest lever an operator has during a mistaken mitigation.
    #[test]
    fn a_protected_prefix_is_never_blackholed() {
        let mut m = module(&[("never-blackhole", "198.51.100.1/32")]);
        let out = m.refine(&want(&["198.51.100.1/32"]), Instant::now());
        assert!(out.effective.is_empty());
        assert!(matches!(out.refused[0].1, Refusal::Protected(_)));
    }

    #[test]
    fn protection_covers_a_whole_range() {
        let mut m = module(&[("never-blackhole", "198.51.100.0/29")]);
        let out = m.refine(&want(&["198.51.100.3/32"]), Instant::now());
        assert!(matches!(out.refused[0].1, Refusal::Protected(_)));
    }

    /// The direction the guard used to miss. Blackholing a covering prefix
    /// blackholes every address inside it, so a protected host must refuse the
    /// aggregate too — otherwise the never-list is escapable by announcing
    /// something shorter.
    #[test]
    fn a_protected_host_is_not_reachable_through_a_covering_prefix() {
        let mut m = module(&[
            ("max-prefix-length", "24"),
            ("never-blackhole", "198.51.100.1/32"),
        ]);
        let out = m.refine(&want(&["198.51.100.0/24"]), Instant::now());
        assert!(
            out.effective.is_empty(),
            "the covering prefix blackholes the protected host"
        );
        assert!(matches!(out.refused[0].1, Refusal::Protected(_)));
    }

    /// An unrelated prefix is still allowed — the overlap test must not become
    /// a blanket refusal.
    #[test]
    fn protection_does_not_refuse_an_unrelated_prefix() {
        let mut m = module(&[("never-blackhole", "198.51.100.1/32")]);
        let out = m.refine(&want(&["198.51.100.2/32"]), Instant::now());
        assert_eq!(out.effective.len(), 1);
        assert!(out.refused.is_empty());
    }

    /// Refused at, not truncated to: a partially applied blackhole set splits
    /// traffic along a line nobody chose.
    #[test]
    fn capacity_refuses_the_excess_and_keeps_the_rest() {
        let mut m = module(&[("max-active", "2")]);
        let out = m.refine(
            &want(&["198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32"]),
            Instant::now(),
        );
        assert_eq!(out.effective.len(), 2);
        assert_eq!(out.refused.len(), 1);
        assert!(matches!(out.refused[0].1, Refusal::AtCapacity { cap: 2 }));
    }

    // -- damping -------------------------------------------------------------

    /// The asymmetry that defines this tier: protection is immediate.
    #[test]
    fn an_announcement_is_not_delayed() {
        let mut m = module(&[("withdraw-hold", "30s")]);
        let out = m.refine(&want(&["198.51.100.5/32"]), Instant::now());
        assert_eq!(out.effective.len(), 1, "announces must not dwell");
        assert!(out.dwelling.is_empty());
    }

    #[test]
    fn a_withdrawal_dwells_before_it_happens() {
        let t0 = Instant::now();
        let mut m = module(&[("withdraw-hold", "30s")]);
        m.refine(&want(&["198.51.100.5/32"]), t0);

        // The dwell starts when the demand disappears, which is this tick.
        let out = m.refine(&[], t0 + Duration::from_secs(10));
        assert_eq!(out.effective.len(), 1, "still held during the dwell");
        assert_eq!(out.dwelling.len(), 1);
        assert_eq!(out.dwelling[0].1, 30, "the full dwell remains");

        let out = m.refine(&[], t0 + Duration::from_secs(25));
        assert_eq!(out.effective.len(), 1, "15s in, still held");
        assert_eq!(out.dwelling[0].1, 15);

        let out = m.refine(&[], t0 + Duration::from_secs(41));
        assert!(out.effective.is_empty(), "released once the dwell expires");
    }

    /// The single-tick dropout. A detector sitting on its threshold must not
    /// oscillate a BGP announcement.
    #[test]
    fn a_demand_that_returns_within_the_dwell_costs_nothing() {
        let t0 = Instant::now();
        let mut m = module(&[("withdraw-hold", "30s")]);
        m.refine(&want(&["198.51.100.5/32"]), t0);

        m.refine(&[], t0 + Duration::from_secs(5));
        let out = m.refine(&want(&["198.51.100.5/32"]), t0 + Duration::from_secs(10));

        assert_eq!(out.effective.len(), 1);
        assert!(
            out.dwelling.is_empty(),
            "the dwell must be cancelled, not merely paused"
        );

        // And it must not release later on the strength of the old mark.
        let out = m.refine(&want(&["198.51.100.5/32"]), t0 + Duration::from_secs(60));
        assert_eq!(out.effective.len(), 1);
    }

    /// A mitigation the engine keeps confirming must never trip the ceiling.
    /// Measuring from first announcement instead of last confirmation would
    /// expire a live mitigation and re-announce it in the same tick.
    #[test]
    fn a_continuously_confirmed_engagement_never_expires() {
        let t0 = Instant::now();
        let mut m = module(&[("withdraw-hold", "30s"), ("max-lifetime", "5m")]);

        for secs in (0..3600).step_by(60) {
            let out = m.refine(&want(&["198.51.100.5/32"]), t0 + Duration::from_secs(secs));
            assert_eq!(out.effective.len(), 1, "expired at {secs}s while confirmed");
            assert!(out.refused.is_empty(), "refused at {secs}s while confirmed");
        }
    }

    /// A policy engine that is merely unreachable must not leave an address
    /// dark forever. The ceiling is the backstop, and it is the only rule that
    /// keeps running while the engine cannot be reached.
    #[test]
    fn an_unconfirmed_engagement_expires_at_the_ceiling() {
        let t0 = Instant::now();
        let mut m = module(&[("withdraw-hold", "30s"), ("max-lifetime", "5m")]);
        m.refine(&want(&["198.51.100.5/32"]), t0);

        let out = m.hold_only(t0 + Duration::from_secs(299));
        assert_eq!(out.effective.len(), 1, "still inside the ceiling");

        let out = m.hold_only(t0 + Duration::from_secs(301));
        assert!(
            out.effective.is_empty(),
            "the ceiling must eventually apply"
        );
        assert!(matches!(out.refused[0].1, Refusal::Expired { .. }));
    }

    /// The hold-only path must never release something merely because the
    /// demand cannot be seen. It has no desired-set parameter precisely so that
    /// there is nothing to release against.
    #[test]
    fn hold_only_never_releases_for_lack_of_demand() {
        let t0 = Instant::now();
        let mut m = module(&[("withdraw-hold", "30s"), ("max-lifetime", "30m")]);
        m.refine(&want(&["198.51.100.5/32"]), t0);

        for secs in (1..=600).step_by(10) {
            let out = m.hold_only(t0 + Duration::from_secs(secs));
            assert_eq!(out.effective.len(), 1, "released at {secs}s");
            assert!(out.dwelling.is_empty(), "must not even start a dwell");
        }
    }

    /// A crash loop must not accumulate hold credit and then release
    /// everything at once.
    #[test]
    fn adopted_engagements_start_their_clocks_from_now() {
        let t0 = Instant::now();
        let mut m = module(&[("max-lifetime", "5m"), ("withdraw-hold", "30s")]);
        m.adopt(Box::new([key("198.51.100.5/32")].into_iter()), t0);

        // Still held well past when it would have expired had the clock been
        // restored from a previous life.
        let out = m.refine(&want(&["198.51.100.5/32"]), t0 + Duration::from_secs(299));
        assert_eq!(out.effective.len(), 1);
    }

    #[test]
    fn adoption_ignores_paths_belonging_to_another_tier() {
        let mut m = module(&[]);
        m.adopt(
            Box::new(
                [PathKey {
                    prefix: "198.51.100.0/24".parse().unwrap(),
                    tier: Tier::Divert,
                }]
                .into_iter(),
            ),
            Instant::now(),
        );
        let out = m.refine(&[], Instant::now());
        assert!(out.effective.is_empty());
    }

    // -- configuration -------------------------------------------------------

    #[test]
    fn an_unknown_directive_is_refused_with_its_line() {
        let mut m = RtbhModule::new();
        let e = m.configure(&section(&[("nonsense", "1")])).unwrap_err();
        assert!(e.contains("line 1"), "{e}");
        assert!(e.contains("nonsense"), "{e}");
    }

    /// A ceiling below the dwell would expire engagements before they could be
    /// released cleanly, which reads as random churn.
    #[test]
    fn a_lifetime_shorter_than_the_dwell_is_refused() {
        let mut m = RtbhModule::new();
        let e = m
            .configure(&section(&[
                ("withdraw-hold", "60s"),
                ("max-lifetime", "30s"),
            ]))
            .unwrap_err();
        assert!(e.contains("must exceed"), "{e}");
    }

    /// The same rule against the *default* ceiling. The check used to live
    /// inside the `max-lifetime` branch, so raising only `withdraw-hold` past
    /// the 30m default was accepted and every undemanded engagement then
    /// expired before its dwell could release it.
    #[test]
    fn a_dwell_longer_than_the_default_lifetime_is_refused() {
        let mut m = RtbhModule::new();
        let e = m
            .configure(&section(&[("withdraw-hold", "45m")]))
            .unwrap_err();
        assert!(e.contains("must exceed"), "{e}");
        assert!(e.contains("line 1"), "should cite the line it saw: {e}");
    }

    #[test]
    fn a_zero_capacity_is_refused_rather_than_silently_disabling_the_tier() {
        let mut m = RtbhModule::new();
        let e = m.configure(&section(&[("max-active", "0")])).unwrap_err();
        assert!(e.contains("refuse every mitigation"), "{e}");
    }

    #[test]
    fn a_bad_prefix_in_never_blackhole_is_refused() {
        let mut m = RtbhModule::new();
        assert!(
            m.configure(&section(&[("never-blackhole", "not-a-prefix")]))
                .is_err()
        );
    }

    #[test]
    fn defaults_are_the_documented_ones() {
        let m = RtbhModule::new();
        assert_eq!(m.max_prefix_len_v4, 32);
        assert_eq!(m.max_prefix_len_v6, 128);
        assert_eq!(m.max_active, 64);
        assert_eq!(m.withdraw_hold, Duration::from_secs(30));
        assert_eq!(m.max_lifetime, Duration::from_secs(1800));
    }
}
