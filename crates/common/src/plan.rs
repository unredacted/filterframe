//! Turning a mitigation list into a desired set of BGP objects.
//!
//! Everything here is a pure function of (mitigations, config). No clock, no
//! I/O, no BGP. That is what lets the whole decision layer be tested
//! exhaustively offline, and what makes `filterframe plan --from-file` a
//! genuine dry run of the daemon's reasoning rather than an approximation of it.
//!
//! Two ideas carry the design.
//!
//! **Desired state is a set, derived from the whole mitigation list at once.**
//! Not a stream of on/off events. Two victims inside one covering prefix
//! collapse to a single divert entry, and the entry survives while either
//! mitigation does. Event-driven toggling gets that wrong and tears down while
//! an attack is still live.
//!
//! **Refcounts are sets of mitigation ids, not integers.** The policy engine
//! paginates newest-first with a `created_at < cursor` predicate, so a
//! concurrent insert can hand the same mitigation back on two pages. A counter
//! would over-count and the engagement would never release; a set is immune,
//! and it also answers "which mitigation went away" in the logs.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{Config, Fact, Tier, TierRule};
use crate::mitigation::Mitigation;

/// What a mitigation was decided to be, and why.
///
/// The rule line is carried so that `status` and `explain` can tell an operator
/// *which* line produced a decision. "why is this blackholed" is the question
/// that gets asked at 3am, and an answer that requires re-deriving the rule
/// table by hand is not an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub mitigation_id: String,
    pub tier: Option<Tier>,
    /// Source line of the rule that matched, or `None` if nothing matched.
    pub rule_line: Option<usize>,
    /// Set when the mitigation matched a rule but filterframe cannot act on it.
    pub unhandled: Option<Unhandled>,
}

/// Why a decided mitigation still produces no engagement.
///
/// These are counted and surfaced rather than dropped. Silently ignoring them
/// is how an operator discovers six months later that half their address space
/// was never protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum Unhandled {
    /// The victim is outside every prefix this node originates.
    OutsideAuthority(String),
    /// A rule selected a tier, but no configured prefix covers the victim in a
    /// way that tier can use.
    NoCoveringPrefix(String),
    /// The rule table matched nothing at all.
    NoRuleMatched,
}

/// One thing filterframe wants to be true, and the mitigations that want it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Engagement {
    pub tier: Tier,
    /// The prefix to act on: a host route for RTBH, the covering prefix for
    /// diversion.
    pub prefix: IpNet,
    /// Mitigation ids wanting this engagement. A set, for the reason in the
    /// module docstring. Ordered so that logs and status output are stable.
    pub demands: BTreeSet<String>,
}

/// The complete output of one planning pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Plan {
    /// What should be true, keyed by (tier, prefix) so it is a genuine set.
    pub engagements: Vec<Engagement>,
    /// Per-mitigation decisions, including the ones that produced nothing.
    pub decisions: Vec<Decision>,
}

impl Plan {
    /// Mitigations that were decided but could not be acted on.
    pub fn unhandled(&self) -> impl Iterator<Item = &Decision> {
        self.decisions.iter().filter(|d| d.unhandled.is_some())
    }
}

/// Decide which tier, if any, a mitigation belongs to.
///
/// First match wins, top to bottom. A rule with no conditions matches
/// everything, which is why the config refuses one that has rules after it.
pub fn classify<'a>(rules: &'a [TierRule], m: &Mitigation) -> Option<&'a TierRule> {
    rules.iter().find(|rule| {
        rule.facts.iter().all(|fact| match fact {
            Fact::Action(v) => m.action.as_str() == v,
            Fact::Vector(v) => &m.vector == v,
            Fact::Customer(v) => m.customer.as_deref() == Some(v.as_str()),
            Fact::AgeAtLeast(d) => m.age >= *d,
            Fact::AgeAtMost(d) => m.age <= *d,
            // No sample means the fact is not established, so it is not true.
            // A rule requiring a rate must not fire on a mitigation we have no
            // rate for — that is what keeps "large and persistent" from
            // quietly degrading into "persistent".
            Fact::BpsAtLeast(threshold) => m.bps.is_some_and(|bps| bps >= *threshold),
            Fact::Acknowledged(v) => m.acknowledged == *v,
        })
    })
}

/// The longest configured prefix containing `victim`, if any.
///
/// A linear scan sorted by prefix length rather than an LPM trie: the
/// authority list is tens of entries, and being obviously correct is worth more
/// here than being fast.
pub fn covering_prefix(candidates: &[IpNet], victim: std::net::IpAddr) -> Option<IpNet> {
    candidates
        .iter()
        .filter(|net| net.contains(&victim))
        .max_by_key(|net| net.prefix_len())
        .copied()
}

/// The host route for a victim: `/32` for IPv4, `/128` for IPv6.
///
/// Built from the address family rather than a fixed length. Hardcoding /32
/// regardless of family is a real bug in a real policy engine, and it silently
/// rejects every IPv6 mitigation at the guardrail.
pub fn host_route(victim: std::net::IpAddr) -> IpNet {
    match victim {
        std::net::IpAddr::V4(a) => {
            IpNet::V4(ipnet::Ipv4Net::new(a, 32).expect("32 is a valid IPv4 prefix length"))
        }
        std::net::IpAddr::V6(a) => {
            IpNet::V6(ipnet::Ipv6Net::new(a, 128).expect("128 is a valid IPv6 prefix length"))
        }
    }
}

/// Derive the desired set from a fresh mitigation list.
///
/// Takes `&[Mitigation]` rather than a view, so a caller with a stale view
/// has nothing to pass. That is the invariant from [`crate::mitigation`]
/// carried through to the place it matters.
pub fn desired_state(cfg: &Config, mitigations: &[Mitigation]) -> Plan {
    let mut engagements: BTreeMap<(Tier, IpNet), BTreeSet<String>> = BTreeMap::new();
    let mut decisions = Vec::with_capacity(mitigations.len());

    for m in mitigations {
        // A mitigation the engine no longer wants in force produces nothing,
        // and is not reported as unhandled — it is simply over.
        if !m.status.is_live() {
            continue;
        }

        // POP filtering is client-side on purpose: the reference policy engine
        // accepts a `pop` query parameter and silently ignores it, so trusting
        // the server here would mean converging on another node's work.
        if let Some(want) = &cfg.policy_source.pop
            && let Some(has) = &m.pop
            && has != want
        {
            continue;
        }

        let Some(rule) = classify(&cfg.tier_rules, m) else {
            decisions.push(Decision {
                mitigation_id: m.id.clone(),
                tier: None,
                rule_line: None,
                unhandled: Some(Unhandled::NoRuleMatched),
            });
            continue;
        };

        let Some(tier) = rule.tier else {
            // An explicit refusal. Decided, and deliberately producing nothing.
            decisions.push(Decision {
                mitigation_id: m.id.clone(),
                tier: None,
                rule_line: Some(rule.line),
                unhandled: None,
            });
            continue;
        };

        // The authority boundary, enforced here as well as at load: nothing is
        // announced for a victim outside the space this node originates.
        if covering_prefix(&cfg.bgp.originate, m.victim).is_none() {
            decisions.push(Decision {
                mitigation_id: m.id.clone(),
                tier: Some(tier),
                rule_line: Some(rule.line),
                unhandled: Some(Unhandled::OutsideAuthority(m.victim.to_string())),
            });
            continue;
        }

        let prefix = match tier {
            // The fast tier acts on the victim itself.
            Tier::Rtbh => host_route(m.victim),
            // The slow tiers act on the covering prefix, because a scrubbing
            // provider will not accept a host route and the edge's policy is
            // written against the aggregate.
            Tier::Divert | Tier::DivertSignal => {
                match covering_prefix(&divertible(cfg), m.victim) {
                    Some(p) => p,
                    None => {
                        decisions.push(Decision {
                            mitigation_id: m.id.clone(),
                            tier: Some(tier),
                            rule_line: Some(rule.line),
                            unhandled: Some(Unhandled::NoCoveringPrefix(m.victim.to_string())),
                        });
                        continue;
                    }
                }
            }
        };

        engagements
            .entry((tier, prefix))
            .or_default()
            .insert(m.id.clone());

        decisions.push(Decision {
            mitigation_id: m.id.clone(),
            tier: Some(tier),
            rule_line: Some(rule.line),
            unhandled: None,
        });
    }

    Plan {
        engagements: engagements
            .into_iter()
            .map(|((tier, prefix), demands)| Engagement {
                tier,
                prefix,
                demands,
            })
            .collect(),
        decisions,
    }
}

/// Prefixes the scrub-divert module is allowed to divert.
///
/// Read from the module's own section rather than modelled in `common`, so that
/// adding a module does not mean editing the shared config types. Malformed
/// entries are skipped here and refused by the module's own validation, which
/// is where the operator gets a line number.
fn divertible(cfg: &Config) -> Vec<IpNet> {
    cfg.modules
        .iter()
        .filter(|m| m.name == "scrub-divert")
        .flat_map(|m| &m.directives)
        .filter(|d| d.key == "divertible-prefix")
        .filter_map(|d| d.args.first())
        .filter_map(|s| s.parse::<IpNet>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mitigation::{ActionType, MitigationStatus};
    use std::time::Duration;

    const CFG: &str = r#"
global
  node-id t
  tier-rule none when acknowledged true
  tier-rule rtbh when age-at-most 45s
  tier-rule divert when action police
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
peer s1
  role scrubber
  address 192.0.2.10
  remote-as 64520
  community 64520:100
  allow-tier divert
module scrub-divert
  divertible-prefix 198.51.100.0/24
"#;

    fn cfg() -> Config {
        Config::parse(CFG).expect("test config must parse")
    }

    fn mit(id: &str, victim: &str, age_secs: u64) -> Mitigation {
        Mitigation {
            id: id.into(),
            victim: victim.parse().unwrap(),
            status: MitigationStatus::Active,
            action: ActionType::Discard,
            vector: "udp_flood".into(),
            customer: None,
            pop: None,
            acknowledged: false,
            age: Duration::from_secs(age_secs),
            ttl_remaining: Some(Duration::from_secs(120)),
            bps: None,
        }
    }

    // -- covering prefix -----------------------------------------------------

    #[test]
    fn longest_match_wins() {
        let nets: Vec<IpNet> = ["198.51.100.0/24", "198.51.100.0/26", "198.51.0.0/16"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let got = covering_prefix(&nets, "198.51.100.5".parse().unwrap()).unwrap();
        assert_eq!(got.prefix_len(), 26);
    }

    #[test]
    fn no_covering_prefix_is_none() {
        let nets: Vec<IpNet> = vec!["198.51.100.0/24".parse().unwrap()];
        assert!(covering_prefix(&nets, "203.0.113.9".parse().unwrap()).is_none());
    }

    /// The bug this function exists to avoid: a fixed /32 for every family
    /// makes every IPv6 mitigation fail its prefix-length guardrail.
    #[test]
    fn host_routes_are_family_aware() {
        assert_eq!(host_route("198.51.100.5".parse().unwrap()).prefix_len(), 32);
        assert_eq!(host_route("2001:db8::5".parse().unwrap()).prefix_len(), 128);
    }

    // -- classification ------------------------------------------------------

    #[test]
    fn first_matching_rule_wins() {
        let c = cfg();
        // 10s old, so the age-at-most rule matches before the catch-all.
        let r = classify(&c.tier_rules, &mit("m1", "198.51.100.5", 10)).unwrap();
        assert_eq!(r.tier, Some(Tier::Rtbh));
        assert_eq!(r.line, 5);
    }

    #[test]
    fn an_acknowledged_mitigation_is_explicitly_refused() {
        let c = cfg();
        let mut m = mit("m1", "198.51.100.5", 10);
        m.acknowledged = true;
        let r = classify(&c.tier_rules, &m).unwrap();
        assert_eq!(r.tier, None, "acknowledged must hit the `none` rule first");
    }

    #[test]
    fn the_catch_all_matches_when_nothing_else_does() {
        let c = cfg();
        // 300s old and discard, so neither the age nor the police rule fires.
        let r = classify(&c.tier_rules, &mit("m1", "198.51.100.5", 300)).unwrap();
        assert_eq!(r.tier, Some(Tier::Rtbh));
        assert!(r.facts.is_empty(), "should be the unconditional rule");
    }

    /// With a sample above the threshold, the rule fires as written.
    #[test]
    fn a_rate_condition_matches_when_a_sample_clears_it() {
        let rules = Config::parse(&CFG.replace(
            "  tier-rule rtbh when age-at-most 45s",
            "  tier-rule divert when bps-at-least 1500mbps",
        ))
        .unwrap()
        .tier_rules;
        let mut m = mit("m1", "198.51.100.5", 300);
        m.bps = Some(2_000_000_000);
        assert_eq!(classify(&rules, &m).unwrap().tier, Some(Tier::Divert));
    }

    /// A sample below the threshold does not.
    #[test]
    fn a_rate_condition_does_not_match_a_sample_below_it() {
        let rules = Config::parse(&CFG.replace(
            "  tier-rule rtbh when age-at-most 45s",
            "  tier-rule divert when bps-at-least 1500mbps",
        ))
        .unwrap()
        .tier_rules;
        let mut m = mit("m1", "198.51.100.5", 300);
        m.bps = Some(100_000_000);
        assert_ne!(classify(&rules, &m).unwrap().tier, Some(Tier::Divert));
    }

    /// A rate condition cannot be satisfied without a rate sample. Firing it
    /// anyway would defeat the point of requiring size *and* persistence.
    #[test]
    fn a_rate_condition_never_matches_without_a_sample() {
        let rules = Config::parse(&CFG.replace(
            "  tier-rule rtbh when age-at-most 45s",
            "  tier-rule divert when bps-at-least 1500mbps",
        ))
        .unwrap()
        .tier_rules;
        let m = mit("m1", "198.51.100.5", 10);
        let r = classify(&rules, &m).unwrap();
        assert_ne!(r.tier, Some(Tier::Divert));
    }

    // -- desired state -------------------------------------------------------

    #[test]
    fn a_live_mitigation_produces_one_engagement() {
        let c = cfg();
        let p = desired_state(&c, &[mit("m1", "198.51.100.5", 10)]);
        assert_eq!(p.engagements.len(), 1);
        assert_eq!(p.engagements[0].tier, Tier::Rtbh);
        assert_eq!(p.engagements[0].prefix.to_string(), "198.51.100.5/32");
    }

    /// The property event-driven toggling gets wrong: two victims inside one
    /// covering prefix are one diversion, and it survives while either does.
    #[test]
    fn two_victims_in_one_prefix_collapse_to_one_divert() {
        let c = cfg();
        let mut a = mit("m1", "198.51.100.5", 300);
        let mut b = mit("m2", "198.51.100.9", 300);
        a.action = ActionType::Police;
        b.action = ActionType::Police;

        let p = desired_state(&c, &[a, b]);
        let diverts: Vec<_> = p
            .engagements
            .iter()
            .filter(|e| e.tier == Tier::Divert)
            .collect();
        assert_eq!(diverts.len(), 1, "one prefix, one engagement");
        assert_eq!(
            diverts[0].demands.len(),
            2,
            "both mitigations must be counted as demands"
        );
    }

    /// The refcount is a set, so the duplicate a paginating API can hand back
    /// across a page boundary cannot inflate it — and therefore cannot stop the
    /// engagement releasing.
    #[test]
    fn a_duplicated_mitigation_counts_once() {
        let c = cfg();
        let m = mit("m1", "198.51.100.5", 10);
        let p = desired_state(&c, &[m.clone(), m]);
        assert_eq!(p.engagements.len(), 1);
        assert_eq!(p.engagements[0].demands.len(), 1);
    }

    #[test]
    fn a_non_live_mitigation_produces_nothing() {
        let c = cfg();
        let mut m = mit("m1", "198.51.100.5", 10);
        m.status = MitigationStatus::Expired;
        let p = desired_state(&c, &[m]);
        assert!(p.engagements.is_empty());
        assert!(
            p.decisions.is_empty(),
            "an ended mitigation is not unhandled"
        );
    }

    /// The authority boundary, enforced at plan time as well as at load.
    #[test]
    fn a_victim_outside_the_authority_is_reported_not_announced() {
        let c = cfg();
        let p = desired_state(&c, &[mit("m1", "203.0.113.9", 10)]);
        assert!(p.engagements.is_empty(), "must announce nothing");
        assert_eq!(p.unhandled().count(), 1, "and must not do so silently");
        assert!(matches!(
            p.decisions[0].unhandled,
            Some(Unhandled::OutsideAuthority(_))
        ));
    }

    #[test]
    fn an_unmatched_mitigation_is_reported_as_unhandled() {
        // A rule table that deliberately matches nothing.
        let c = Config::parse(
            &CFG.replace("  tier-rule none when acknowledged true", "")
                .replace("  tier-rule rtbh when age-at-most 45s", "")
                .replace("  tier-rule divert when action police", "")
                .replace(
                    "  tier-rule rtbh\n",
                    "  tier-rule rtbh when vector nothing_matches\n",
                ),
        )
        .unwrap();
        let p = desired_state(&c, &[mit("m1", "198.51.100.5", 10)]);
        assert!(p.engagements.is_empty());
        assert!(matches!(
            p.decisions[0].unhandled,
            Some(Unhandled::NoRuleMatched)
        ));
    }

    /// A `none` rule is a decision, not a gap — it must not be reported as
    /// unhandled, or a deliberate exception would look like a config error.
    #[test]
    fn an_explicit_refusal_is_not_unhandled() {
        let c = cfg();
        let mut m = mit("m1", "198.51.100.5", 10);
        m.acknowledged = true;
        let p = desired_state(&c, &[m]);
        assert!(p.engagements.is_empty());
        assert_eq!(p.unhandled().count(), 0);
        assert!(
            p.decisions[0].rule_line.is_some(),
            "the rule is still cited"
        );
    }

    #[test]
    fn a_decision_carries_the_line_that_made_it() {
        let c = cfg();
        let p = desired_state(&c, &[mit("m1", "198.51.100.5", 10)]);
        assert_eq!(p.decisions[0].rule_line, Some(5));
    }

    /// The reference policy engine accepts a `pop` parameter and ignores it, so
    /// filtering has to happen here or this node converges on another's work.
    #[test]
    fn mitigations_for_another_pop_are_filtered_client_side() {
        let c = Config::parse(&CFG.replace(
            "  url https://policy.example.net",
            "  url https://policy.example.net\n  pop iad1",
        ))
        .unwrap();

        let mut mine = mit("m1", "198.51.100.5", 10);
        mine.pop = Some("iad1".into());
        let mut theirs = mit("m2", "198.51.100.9", 10);
        theirs.pop = Some("ord1".into());

        let p = desired_state(&c, &[mine, theirs]);
        assert_eq!(p.engagements.len(), 1);
        assert_eq!(p.decisions.len(), 1);
    }

    #[test]
    fn planning_an_empty_list_is_an_empty_plan_not_an_error() {
        let c = cfg();
        let p = desired_state(&c, &[]);
        assert!(p.engagements.is_empty());
        assert!(p.decisions.is_empty());
    }
}
