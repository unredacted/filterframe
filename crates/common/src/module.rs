//! What a mitigation tier is, and where it sits in the loop.
//!
//! The planner decides *what should be mitigated*. A tier module decides *what
//! this node will actually hold*, and the two are not the same thing: a tier
//! applies guards that refuse dangerous work, and damping that refuses churn.
//!
//! Modules are pure over `(desired, now)`. They own no I/O, speak no BGP and
//! read no clock of their own — the tick hands them a monotonic instant. That
//! is what makes every damping rule testable by advancing a number, and it is
//! why a flap-budget bug can be found in a unit test rather than in production
//! at three in the morning.
//!
//! The reconciler converges on whatever a module returns. A module that refuses
//! something is not failing; it is doing its job, and the refusal is counted and
//! surfaced rather than swallowed.

use std::collections::BTreeSet;
use std::time::Instant;

use serde::Serialize;

use crate::bgp::PathKey;
use crate::config::{ModuleSection, Tier};
use crate::plan::Engagement;

/// Why a module declined to hold something the planner asked for.
///
/// Each variant is a distinct operator story and a distinct metric label. They
/// are never merged into one string, because "we refused 47 things" is not an
/// answer anyone can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "reason", content = "detail")]
pub enum Refusal {
    /// The prefix is shorter than the module's floor. Blackholing an aggregate
    /// drops the attack and the customer together.
    PrefixTooShort { got: u8, floor: u8 },
    /// The prefix matches an operator's explicit never-touch list.
    Protected(String),
    /// The module is already holding as many engagements as it is allowed.
    ///
    /// Refused at, never truncated to: a partially applied set splits traffic
    /// along a line nobody chose.
    AtCapacity { cap: usize },
    /// The engagement has been held longer than the module's ceiling without
    /// being re-confirmed.
    Expired { held_secs: u64, ceiling_secs: u64 },
    /// The prefix is not one this node is contracted to divert.
    ///
    /// Diverting a prefix the scrubbing contract does not cover leaves it
    /// attracting nothing while transit is suppressed — a black hole built by
    /// hand.
    NotDivertible(String),
    /// The path scrubbed traffic returns over is not usable.
    ///
    /// Not a failure: the demand stays, and the diversion proceeds once the
    /// path recovers. The fast tier picks it up meanwhile, because "we cannot
    /// divert" must never mean "we do nothing".
    ReturnPathDown,
}

impl Refusal {
    /// Stable label for metrics. Append-only once shipped.
    pub fn label(&self) -> &'static str {
        match self {
            Self::PrefixTooShort { .. } => "prefix-too-short",
            Self::Protected(_) => "protected",
            Self::AtCapacity { .. } => "at-capacity",
            Self::Expired { .. } => "expired",
            Self::NotDivertible(_) => "not-divertible",
            Self::ReturnPathDown => "return-path-down",
        }
    }

    /// A sentence fit to put in front of an operator, not just a label.
    pub fn describe(&self) -> String {
        match self {
            Self::PrefixTooShort { got, floor } => format!(
                "prefix is /{got}, and this module will not act on anything shorter than /{floor}"
            ),
            Self::Protected(n) => format!("matches the never-blackhole entry {n}"),
            Self::AtCapacity { cap } => {
                format!("already holding the maximum of {cap} engagements")
            }
            Self::Expired {
                held_secs,
                ceiling_secs,
            } => format!(
                "unconfirmed for {held_secs}s, past the {ceiling_secs}s ceiling"
            ),
            Self::NotDivertible(p) => {
                format!("{p} is not listed as a divertible-prefix")
            }
            Self::ReturnPathDown => {
                "the return path is not usable, so diversion is blocked (the fast tier still applies)"
                    .into()
            }
        }
    }
}

/// What a module wants to be true after applying its own rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TierOutcome {
    /// Everything the module wants held right now, including engagements that
    /// are only still present because a damping timer has not run out.
    pub effective: BTreeSet<PathKey>,
    /// Work the planner asked for that this module will not do.
    pub refused: Vec<(PathKey, Refusal)>,
    /// Engagements no longer demanded, still held while a dwell runs.
    ///
    /// Surfaced separately from `effective` so `status` can say "releases in
    /// 12s unless re-demanded" rather than leaving an operator to wonder why a
    /// blackhole outlived its mitigation.
    pub dwelling: Vec<(PathKey, u64)>,
}

/// What is known about the path scrubbed traffic returns over.
///
/// Three-valued on purpose. `Blocked` and `Down` both prevent a *new*
/// diversion, but only `Down` justifies tearing down a working one — an
/// unreadable sysfs file is a bad reason to move a customer's prefix across the
/// Internet, and collapsing the two would make it one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReturnPath {
    /// Confirmed usable.
    Up,
    /// Cannot be confirmed. Blocks engaging; does not tear anything down.
    Blocked,
    /// Confirmed unusable. While diverted this is an emergency: clean traffic
    /// is entering a tunnel that goes nowhere, which is a hard outage for the
    /// whole prefix rather than just the victim.
    Down,
}

impl ReturnPath {
    /// Whether a new diversion may begin.
    pub fn allows_engage(self) -> bool {
        matches!(self, Self::Up)
    }

    /// Whether an engaged diversion must be undone now.
    pub fn demands_return(self) -> bool {
        matches!(self, Self::Down)
    }
}

/// How much of a quorum a speaker could actually establish for one path.
///
/// Counted by the reconciler from [`crate::bgp::Advertisement`] verdicts and
/// handed to whichever module owns the path, so that `common` carries the
/// arithmetic and no module has to speak BGP to learn whether its announcement
/// landed.
///
/// The two counts are deliberately separate rather than a ratio.
/// `confirmed` drives "we may proceed"; `settled_negative` drives "waiting will
/// not help", which is what lets a doomed sequence unwind at once instead of
/// burning a deadline. A peer that answered [`crate::bgp::Advertisement::Unknown`]
/// is in **neither** count — an unanswerable question is not a yes and not a no.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct PathEvidence {
    /// Peers confirming the path at or above the fidelity the caller required.
    pub confirmed: u8,
    /// Peers whose answer is settled and negative.
    pub settled_negative: u8,
}

impl PathEvidence {
    /// Whether anything at all was established, either way.
    ///
    /// A speaker that cannot answer produces no evidence, and no evidence must
    /// never be read as a negative one: it leaves a sequence where it is rather
    /// than unwinding it.
    pub fn is_empty(self) -> bool {
        self.confirmed == 0 && self.settled_negative == 0
    }
}

/// One mitigation mechanism.
///
/// Implementations live in their own crates under `crates/modules/`, depend
/// only on this crate, and never on each other. The CLI is the only thing that
/// knows all of them.
pub trait TierModule: Send {
    /// Which tier this module serves.
    fn tier(&self) -> Tier;

    /// Configure from this module's section of the config file.
    ///
    /// `common` deliberately does not know what any module accepts: each parses
    /// and validates its own directives, so adding a module never means editing
    /// the shared grammar. Errors are returned with the offending line so the
    /// operator gets the same quality of message as the core parser gives.
    fn configure(&mut self, section: &ModuleSection) -> Result<(), String>;

    /// Take ownership of engagements a previous incarnation left announced.
    ///
    /// Without this a restarted daemon would see paths no module claims,
    /// compute them as surplus and withdraw the lot. Implementations must start
    /// every clock from `now` rather than from any persisted timestamp: a crash
    /// loop that restored accumulated hold credit would satisfy every dwell at
    /// once and release everything together.
    fn adopt(&mut self, existing: Box<dyn Iterator<Item = PathKey> + '_>, now: Instant);

    /// What to hold while the policy engine cannot be reached.
    ///
    /// Takes no desired set, because there is none — that is the point. An
    /// implementation must not release anything for lack of demand here. The
    /// only thing it may remove is work its own ceiling has expired, which is
    /// the bounded exception that stops an engine outage leaving an address
    /// dark forever.
    fn hold_only(&mut self, now: Instant) -> TierOutcome;

    /// Report whether the return path for scrubbed traffic is usable.
    ///
    /// A no-op for tiers that do not depend on one. The divert tier gates on
    /// [`ReturnPath::allows_engage`] and treats [`ReturnPath::demands_return`]
    /// while engaged as an emergency.
    fn set_return_path(&mut self, _path: ReturnPath, _now: Instant) {}

    /// Report what the speaker could establish about a path this module holds.
    ///
    /// A no-op for tiers that act on a single announcement and need no
    /// confirmation — the fast tier withdraws nothing on the strength of a
    /// quorum, so it has no use for one. The divert tier does: it suppresses a
    /// prefix toward transit, and the whole safety argument is that it never
    /// does so before enough of the scrubber's reflectors have the path.
    ///
    /// Called only for keys in the module's own effective set, and only when the
    /// speaker can produce evidence meaning more than "we made a local function
    /// call" — see [`crate::bgp::RibObserver::max_fidelity`]. An implementation
    /// must treat [`PathEvidence::is_empty`] as *no information* and leave its
    /// sequence where it is.
    fn observe(&mut self, _key: &PathKey, _evidence: PathEvidence, _now: Instant) {}

    /// Lines describing this module's own internal progress, for `status`.
    ///
    /// The reconciler reports what is *announced*; only the module knows where a
    /// multi-step sequence has got to. A prefix stuck partway through one is
    /// invisible in the engagement list — it looks like a normal announcement —
    /// so it has to be said here or not at all.
    fn progress(&self, _now: Instant) -> Vec<String> {
        Vec::new()
    }

    /// Serialise whatever this module must remember across a restart.
    ///
    /// An opaque string: `common` does not know or care about the format, so a
    /// module can change how it persists without touching anything shared.
    /// Most modules return `None` — almost nothing needs persisting, because
    /// desired state is recomputed every tick and actual state is read back
    /// from the speaker.
    ///
    /// The exception is *which direction a sequence was moving* when the
    /// process died. A prefix announced two ways is simultaneously "engaging,
    /// step one done" and "tearing down, step one done", and no amount of
    /// reading the world distinguishes them.
    fn journal(&self) -> Option<String> {
        None
    }

    /// Resume from a journal this module wrote.
    ///
    /// The journal records intent, not truth. An implementation must resolve
    /// toward the safer continuation rather than assuming the world matches,
    /// and must restart every clock from `now`.
    fn restore_journal(&mut self, _blob: &str, _now: Instant) {}

    /// Decide what to hold, given what the planner wants and the current
    /// monotonic time.
    ///
    /// **Monotonic, always.** Every damping decision here is a comparison of
    /// `Instant`s. Wall-clock time can step backwards under NTP, and a hold
    /// that expires because the clock moved is a mitigation that flaps for
    /// reasons entirely unrelated to the attack.
    fn refine(&mut self, desired: &[Engagement], now: Instant) -> TierOutcome;
}

/// Look up a single-valued directive in a module section.
///
/// Small helpers rather than a shared derive: modules are few, their sections
/// are small, and an explicit parse per directive is what lets each carry an
/// error message that names the accepted forms.
pub fn directive<'a>(section: &'a ModuleSection, key: &str) -> Option<(&'a str, usize)> {
    section
        .directives
        .iter()
        .find(|d| d.key == key)
        .and_then(|d| d.args.first().map(|a| (a.as_str(), d.line)))
}

/// Every value given for a repeatable directive.
pub fn directives<'a>(section: &'a ModuleSection, key: &str) -> Vec<(&'a str, usize)> {
    section
        .directives
        .iter()
        .filter(|d| d.key == key)
        .filter_map(|d| d.args.first().map(|a| (a.as_str(), d.line)))
        .collect()
}

/// Reject any directive in `section` that is not in `known`.
///
/// The same rule the core grammar applies, extended to module sections: a
/// mistyped safety guard must fail at load, not be silently absent.
pub fn reject_unknown(section: &ModuleSection, known: &[&str]) -> Result<(), String> {
    for d in &section.directives {
        if !known.contains(&d.key.as_str()) {
            return Err(format!(
                "line {}: unknown directive `{}` in module `{}`; accepted here: {}",
                d.line,
                d.key,
                section.name,
                known.join(", ")
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RawDirective;

    fn section(pairs: &[(&str, &str)]) -> ModuleSection {
        ModuleSection {
            name: "test".into(),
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

    #[test]
    fn directive_lookup_returns_the_value_and_its_line() {
        let s = section(&[("a", "1"), ("b", "2")]);
        assert_eq!(directive(&s, "b"), Some(("2", 2)));
        assert_eq!(directive(&s, "missing"), None);
    }

    #[test]
    fn repeatable_directives_are_all_returned() {
        let s = section(&[("x", "1"), ("y", "9"), ("x", "2")]);
        assert_eq!(directives(&s, "x"), vec![("1", 1), ("2", 3)]);
    }

    /// A mistyped guard must fail at load. Silently ignoring it means an
    /// operator believes a safety rule is in force when it is not.
    #[test]
    fn an_unknown_module_directive_is_refused_with_its_line() {
        let s = section(&[("known", "1"), ("typoed", "2")]);
        let e = reject_unknown(&s, &["known"]).unwrap_err();
        assert!(e.contains("line 2"), "{e}");
        assert!(e.contains("typoed"), "{e}");
        assert!(e.contains("known"), "should list what is accepted: {e}");
    }

    #[test]
    fn refusal_labels_are_stable_and_distinct() {
        let all = [
            Refusal::PrefixTooShort { got: 24, floor: 32 },
            Refusal::Protected("198.51.100.1/32".into()),
            Refusal::AtCapacity { cap: 64 },
            Refusal::Expired {
                held_secs: 1,
                ceiling_secs: 2,
            },
            Refusal::NotDivertible("198.51.100.0/24".into()),
            Refusal::ReturnPathDown,
        ];
        let labels: BTreeSet<_> = all.iter().map(|r| r.label()).collect();
        assert_eq!(labels.len(), all.len(), "labels must be distinct");
    }

    /// A label is for a metric; an operator reading `status` needs a sentence.
    #[test]
    fn every_refusal_explains_itself() {
        let all = [
            Refusal::PrefixTooShort { got: 24, floor: 32 },
            Refusal::Protected("198.51.100.1/32".into()),
            Refusal::AtCapacity { cap: 64 },
            Refusal::Expired {
                held_secs: 1,
                ceiling_secs: 2,
            },
            Refusal::NotDivertible("198.51.100.0/24".into()),
            Refusal::ReturnPathDown,
        ];
        for r in &all {
            let d = r.describe();
            assert!(d.len() > 20, "{r:?} explains itself too tersely: {d}");
        }
        // The detail an operator needs must survive into the sentence.
        assert!(
            Refusal::Protected("198.51.100.1/32".into())
                .describe()
                .contains("198.51.100.1/32")
        );
    }
}
