//! Is the return path usable?
//!
//! Diverting traffic to a scrubbing provider is only half of it. The cleaned
//! traffic comes back over a tunnel, and if that tunnel is not carrying, the
//! diversion is not a mitigation — it is a hole. So the divert tier is gated on
//! this, and a return path that dies *while* diverted is the most urgent
//! condition in the daemon: every second is a hard outage for the whole prefix
//! rather than just the victim.
//!
//! # `operstate` is the wrong check, and it is the interesting bug here
//!
//! GRE tunnels have no carrier. The kernel therefore never sets an RFC 2863
//! operational state for them and reports `unknown` forever — which, per the
//! kernel's own documentation, means the interface "must be considered
//! usable". A gate written as `operstate == "up"` refuses to divert on a
//! perfectly healthy tunnel, in production, only during an attack.
//!
//! So the admin flag is read from `flags` instead, and `unknown` is accepted.
//!
//! # Liveness needs more than a flag
//!
//! Linux has no GRE keepalives. A tunnel whose far end has vanished stays `UP`
//! forever, so the interface flag alone establishes almost nothing. Real
//! evidence is traffic: the receive counter moving while diverted. This module
//! reads what the kernel can tell it and leaves ICMP probing to a later slice —
//! and, importantly, reports `Unknown` rather than `Up` when it cannot tell.

use std::path::{Path, PathBuf};
use std::time::Instant;

/// Consecutive failures before a path is declared down.
///
/// Fast to distrust: three probes is a few seconds, and continuing to divert
/// into a dead tunnel is worse than a slightly twitchy gate.
pub const FAIL_THRESHOLD: u32 = 3;

/// Consecutive successes before a recovered path is trusted again.
///
/// Deliberately larger than [`FAIL_THRESHOLD`]. Asymmetric on purpose: a
/// flapping tunnel that is trusted quickly produces a divert loop, and each
/// cycle of that is real BGP churn at every peer involved.
pub const RECOVER_THRESHOLD: u32 = 5;

/// What the kernel says about an interface right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// Administratively up, and — where the kernel offers an opinion — not
    /// reporting a dead lower layer.
    Up,
    Down {
        why: String,
    },
    /// The interface could not be read at all. Never rendered as either of the
    /// others: diverting into a path we cannot verify is the same bet as
    /// diverting into a dead one.
    Unknown {
        why: String,
    },
}

/// The gate's own state, with hysteresis.
///
/// Every non-`Up` variant carries *why*. Dropping the reason from a failing
/// reading meant the daemon logged a bare `state=down` for what this module
/// calls the most urgent condition it can report — an operator paged about a
/// diversion being torn down could not tell an admin-down interface from a
/// vanished one without going to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    Up,
    /// Failing, but not yet enough to act on.
    Degraded {
        failures: u32,
        why: String,
    },
    Down {
        since: Instant,
        why: String,
    },
    Unknown {
        why: String,
    },
}

impl Gate {
    /// Whether the divert tier may engage.
    ///
    /// `Unknown` blocks exactly as `Down` does. A path we cannot verify is not
    /// a path we may bet a customer's prefix on.
    pub fn allows_divert(&self) -> bool {
        matches!(self, Self::Up)
    }

    /// The shared three-valued signal the tier modules act on.
    pub fn as_return_path(&self) -> filterframe_common::module::ReturnPath {
        use filterframe_common::module::ReturnPath;
        match self {
            Self::Up => ReturnPath::Up,
            Self::Down { .. } => ReturnPath::Down,
            // Degraded is failing but unconfirmed, so it blocks engaging
            // without undoing anything — the same treatment as Unknown.
            Self::Degraded { .. } | Self::Unknown { .. } => ReturnPath::Blocked,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Up => "up".into(),
            Self::Degraded { failures, why } => {
                format!("degraded ({failures} consecutive failures: {why})")
            }
            Self::Down { why, .. } => format!("down ({why})"),
            Self::Unknown { why } => format!("cannot determine ({why})"),
        }
    }
}

/// Watches one interface, applying hysteresis to its readings.
#[derive(Debug)]
pub struct ReturnPathProbe {
    interface: String,
    sysfs_root: PathBuf,
    gate: Gate,
    successes: u32,
}

impl ReturnPathProbe {
    pub fn new(interface: impl Into<String>) -> Self {
        Self::with_root(interface, "/sys/class/net")
    }

    /// Read from an alternative sysfs root.
    ///
    /// Exists so the whole gate can be tested against a fake tree rather than
    /// requiring a real tunnel — which is what makes the `operstate = unknown`
    /// case testable at all, since it is the case a developer's laptop cannot
    /// reproduce.
    pub fn with_root(interface: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        Self {
            interface: interface.into(),
            sysfs_root: root.into(),
            // Starts unknown, not up: nothing has been established yet, and
            // claiming otherwise would let the first tick divert blind.
            gate: Gate::Unknown {
                why: "not yet probed".into(),
            },
            successes: 0,
        }
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    /// Take one reading and fold it into the gate.
    pub fn poll(&mut self, now: Instant) -> &Gate {
        let reading = self.read();
        self.apply(reading, now);
        &self.gate
    }

    /// Fold a reading in. Separated from I/O so hysteresis is testable.
    pub fn apply(&mut self, reading: Reading, now: Instant) {
        match reading {
            Reading::Up => {
                self.successes += 1;
                self.gate = match &self.gate {
                    Gate::Up => Gate::Up,
                    // Anything other than Up must prove itself for longer than
                    // it took to lose trust — including Degraded.
                    //
                    // Returning to Up from Degraded on a single success was a
                    // real bug: a path alternating down/up recovered on every
                    // other reading, never accumulated failures, and so was
                    // never declared down. A tunnel that flaps once a second
                    // would have read as healthy forever.
                    _ if self.successes >= RECOVER_THRESHOLD => Gate::Up,
                    other => other.clone(),
                };
            }
            Reading::Down { why } => {
                self.successes = 0;
                self.gate = match &self.gate {
                    Gate::Degraded { failures, .. } if failures + 1 >= FAIL_THRESHOLD => {
                        Gate::Down { since: now, why }
                    }
                    Gate::Degraded { failures, .. } => Gate::Degraded {
                        failures: failures + 1,
                        why,
                    },
                    // The reason is refreshed but `since` is not: how long it has
                    // been down is what an operator is timing, and restarting
                    // that on every poll would erase it.
                    Gate::Down { since, .. } => Gate::Down { since: *since, why },
                    // First failure from up or unknown.
                    _ => {
                        if FAIL_THRESHOLD <= 1 {
                            Gate::Down { since: now, why }
                        } else {
                            Gate::Degraded { failures: 1, why }
                        }
                    }
                };
            }
            Reading::Unknown { why } => {
                // Not a failure, and not a success. It blocks engaging without
                // tearing down what is working.
                self.successes = 0;
                if !matches!(self.gate, Gate::Down { .. }) {
                    self.gate = Gate::Unknown { why };
                }
            }
        }
    }

    /// Read the interface's current condition from sysfs.
    ///
    /// Linux only. sysfs does not exist elsewhere, and on a developer's macOS
    /// machine every path under it is absent — which, read as a failure, put the
    /// gate into `Down`, tore down every diversion and refused every new one.
    /// The unit tests never caught it because they point `sysfs_root` at a
    /// fabricated tree, so the gate stayed green while the daemon was broken on
    /// the platform the project promises to develop on.
    #[cfg(target_os = "linux")]
    fn read(&self) -> Reading {
        let dir = self.sysfs_root.join(&self.interface);
        if !dir.exists() {
            // `Unknown`, not `Down`. A path we cannot find is a path we cannot
            // assess, and only a *confirmed* failure may undo a working
            // diversion — a typo in `return-tunnel` must not be able to move a
            // customer's prefix back across the Internet. It still blocks a new
            // diversion, which is the half that matters for a name that is
            // simply wrong.
            return Reading::Unknown {
                why: format!(
                    "interface {} is not present under {}",
                    self.interface,
                    self.sysfs_root.display()
                ),
            };
        }
        read_interface(&dir)
    }

    /// Off Linux there is no sysfs to read, so nothing can be established.
    ///
    /// Reported as `Unknown` rather than either verdict: the divert tier is
    /// gated off, which is correct — this is not a filter node — and nothing
    /// already up is torn down.
    #[cfg(not(target_os = "linux"))]
    fn read(&self) -> Reading {
        // Honour an explicitly provided root anyway, so the hysteresis and the
        // sysfs rules stay testable on a developer machine.
        let dir = self.sysfs_root.join(&self.interface);
        if dir.exists() {
            return read_interface(&dir);
        }
        Reading::Unknown {
            why: "this platform has no sysfs; the return path cannot be verified here".into(),
        }
    }
}

/// Decide an interface's condition from its sysfs directory.
///
/// Public so the rule — and specifically the `operstate = unknown` case — can be
/// tested against a fabricated tree.
pub fn read_interface(dir: &Path) -> Reading {
    // IFF_UP is bit 0 of `flags`. This is the check that matters: a GRE tunnel
    // has no carrier, so the kernel never sets an operational state for it.
    let flags = match std::fs::read_to_string(dir.join("flags")) {
        Ok(s) => s,
        Err(e) => {
            return Reading::Unknown {
                why: format!("cannot read flags: {e}"),
            };
        }
    };
    let flags = flags.trim().trim_start_matches("0x");
    let Ok(bits) = u32::from_str_radix(flags, 16) else {
        return Reading::Unknown {
            why: format!("flags value {flags:?} is not hexadecimal"),
        };
    };
    if bits & 0x1 == 0 {
        return Reading::Down {
            why: "administratively down (IFF_UP is clear)".into(),
        };
    }

    // Only *contradicting* operational states are treated as failures.
    // `unknown` is what a GRE tunnel reports forever, and the kernel documents
    // it as meaning the interface must be considered usable — treating it as a
    // failure would refuse to divert on a perfectly healthy tunnel.
    match std::fs::read_to_string(dir.join("operstate")) {
        Ok(s) => match s.trim() {
            "down" => Reading::Down {
                why: "operstate is down".into(),
            },
            "lowerlayerdown" => Reading::Down {
                why: "operstate is lowerlayerdown".into(),
            },
            _ => Reading::Up,
        },
        // No operstate at all is fine; the admin flag already said up.
        Err(_) => Reading::Up,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_iface(tag: &str, flags: &str, operstate: Option<&str>) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ff-probe-{}-{tag}", std::process::id()));
        let dir = root.join("gre0");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("flags"), flags).unwrap();
        if let Some(o) = operstate {
            std::fs::write(dir.join("operstate"), o).unwrap();
        }
        root
    }

    /// **The bug this module exists to avoid.** GRE tunnels report `unknown`
    /// forever, and a gate written against `operstate == "up"` would refuse to
    /// divert on a perfectly healthy one — in production, during an attack.
    #[test]
    fn a_gre_tunnel_reporting_unknown_operstate_is_usable() {
        let root = fake_iface("gre", "0x1003", Some("unknown"));
        assert_eq!(read_interface(&root.join("gre0")), Reading::Up);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_interface_with_no_operstate_at_all_is_usable() {
        let root = fake_iface("nostate", "0x1003", None);
        assert_eq!(read_interface(&root.join("gre0")), Reading::Up);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_administratively_down_interface_is_down() {
        let root = fake_iface("admindown", "0x1002", Some("unknown"));
        assert!(matches!(
            read_interface(&root.join("gre0")),
            Reading::Down { .. }
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_contradicting_operstate_is_down() {
        for state in ["down", "lowerlayerdown"] {
            let root = fake_iface("contradict", "0x1003", Some(state));
            assert!(
                matches!(read_interface(&root.join("gre0")), Reading::Down { .. }),
                "{state} should be down"
            );
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn an_unreadable_interface_is_unknown_not_down() {
        let root = fake_iface("unreadable", "0x1003", None);
        std::fs::remove_file(root.join("gre0").join("flags")).unwrap();
        assert!(matches!(
            read_interface(&root.join("gre0")),
            Reading::Unknown { .. }
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An interface that is not there blocks a new diversion but must never tear
    /// down a working one.
    ///
    /// It used to read as a confirmed `Down`, which meant a typo in
    /// `return-tunnel` — or simply running on a machine with no sysfs — was
    /// enough to move a customer's prefix back across the Internet. "I cannot
    /// find it" is not "I have confirmed it is dead".
    #[test]
    fn a_missing_interface_blocks_but_does_not_demand_a_return() {
        let mut p = ReturnPathProbe::with_root("nope0", std::env::temp_dir());
        for _ in 0..=FAIL_THRESHOLD {
            p.poll(Instant::now());
        }
        assert!(
            matches!(p.gate(), Gate::Unknown { .. }),
            "got {:?}",
            p.gate()
        );
        assert!(!p.gate().allows_divert(), "must still block a new divert");
        assert!(
            !p.gate().as_return_path().demands_return(),
            "an absent interface must not undo a working diversion"
        );
        assert!(
            p.gate().describe().contains("nope0") || p.gate().describe().contains("no sysfs"),
            "the reason must name what was looked for: {}",
            p.gate().describe()
        );
    }

    // -- hysteresis ----------------------------------------------------------

    /// Nothing has been established at startup, and claiming otherwise would
    /// let the first tick divert blind.
    #[test]
    fn a_fresh_probe_starts_unknown_not_up() {
        let p = ReturnPathProbe::new("gre0");
        assert!(matches!(p.gate(), Gate::Unknown { .. }));
        assert!(!p.gate().allows_divert());
    }

    #[test]
    fn one_failure_degrades_rather_than_declaring_down() {
        let now = Instant::now();
        let mut p = ReturnPathProbe::new("gre0");
        p.apply(Reading::Up, now);
        p.apply(Reading::Up, now);
        p.apply(Reading::Up, now);
        p.apply(Reading::Up, now);
        p.apply(Reading::Up, now);
        assert!(p.gate().allows_divert());

        p.apply(Reading::Down { why: "x".into() }, now);
        assert!(matches!(p.gate(), Gate::Degraded { failures: 1, .. }));
        assert!(
            !p.gate().allows_divert(),
            "degraded must not permit a new divert"
        );
        assert!(
            !p.gate().as_return_path().demands_return(),
            "one blip must not tear down a working diversion"
        );
    }

    #[test]
    fn the_threshold_declares_it_down() {
        let now = Instant::now();
        let mut p = ReturnPathProbe::new("gre0");
        for _ in 0..RECOVER_THRESHOLD {
            p.apply(Reading::Up, now);
        }
        for _ in 0..FAIL_THRESHOLD {
            p.apply(Reading::Down { why: "x".into() }, now);
        }
        assert!(p.gate().as_return_path().demands_return());
    }

    /// Asymmetric on purpose: a flapping tunnel trusted quickly produces a
    /// divert loop, and every cycle is real BGP churn.
    #[test]
    fn recovery_takes_longer_than_failure() {
        let now = Instant::now();
        let mut p = ReturnPathProbe::new("gre0");
        for _ in 0..FAIL_THRESHOLD {
            p.apply(Reading::Down { why: "x".into() }, now);
        }
        assert!(p.gate().as_return_path().demands_return());

        for i in 1..RECOVER_THRESHOLD {
            p.apply(Reading::Up, now);
            assert!(
                !p.gate().allows_divert(),
                "trusted again after only {i} successes"
            );
        }
        p.apply(Reading::Up, now);
        assert!(p.gate().allows_divert());
    }

    /// A single success must not reset the failure count and let a flapping
    /// path avoid ever being declared down.
    #[test]
    fn an_intermittent_success_does_not_prevent_declaring_down() {
        let now = Instant::now();
        let mut p = ReturnPathProbe::new("gre0");
        for _ in 0..RECOVER_THRESHOLD {
            p.apply(Reading::Up, now);
        }
        for _ in 0..20 {
            p.apply(Reading::Down { why: "x".into() }, now);
            p.apply(Reading::Up, now);
        }
        // Never sustains RECOVER_THRESHOLD successes, so it never returns to Up
        // and keeps blocking new diversions.
        assert!(
            !p.gate().allows_divert(),
            "a flapping path must not read as up"
        );
    }

    /// An unreadable sysfs file is a bad reason to move a customer's traffic
    /// across the Internet.
    #[test]
    fn unknown_blocks_engaging_but_does_not_tear_down() {
        let now = Instant::now();
        let mut p = ReturnPathProbe::new("gre0");
        for _ in 0..RECOVER_THRESHOLD {
            p.apply(Reading::Up, now);
        }
        p.apply(
            Reading::Unknown {
                why: "permission denied".into(),
            },
            now,
        );
        assert!(!p.gate().allows_divert());
        assert!(!p.gate().as_return_path().demands_return());
    }

    /// Once confirmed down, an unreadable reading must not upgrade it.
    #[test]
    fn unknown_does_not_clear_a_confirmed_down() {
        let now = Instant::now();
        let mut p = ReturnPathProbe::new("gre0");
        for _ in 0..FAIL_THRESHOLD {
            p.apply(Reading::Down { why: "x".into() }, now);
        }
        p.apply(Reading::Unknown { why: "x".into() }, now);
        assert!(p.gate().as_return_path().demands_return());
    }

    /// The distinction that matters: only a confirmed failure may undo a
    /// working diversion.
    #[test]
    fn only_a_confirmed_down_demands_a_return() {
        use filterframe_common::module::ReturnPath;
        assert_eq!(Gate::Up.as_return_path(), ReturnPath::Up);
        assert_eq!(
            Gate::Degraded {
                failures: 1,
                why: "x".into()
            }
            .as_return_path(),
            ReturnPath::Blocked
        );
        assert_eq!(
            Gate::Unknown { why: "x".into() }.as_return_path(),
            ReturnPath::Blocked
        );
        assert_eq!(
            Gate::Down {
                since: Instant::now(),
                why: "x".into()
            }
            .as_return_path(),
            ReturnPath::Down
        );

        assert!(
            !ReturnPath::Blocked.demands_return(),
            "blocked must not tear down"
        );
        assert!(!ReturnPath::Blocked.allows_engage());
        assert!(ReturnPath::Down.demands_return());
    }

    #[test]
    fn the_gate_describes_itself_usefully() {
        assert!(Gate::Up.describe().contains("up"));
        let degraded = Gate::Degraded {
            failures: 2,
            why: "operstate is down".into(),
        }
        .describe();
        assert!(degraded.contains('2'), "{degraded}");
        assert!(
            degraded.contains("operstate is down"),
            "the reason must survive into the description: {degraded}"
        );
        // The most urgent condition the daemon reports must never be a bare
        // "down" with no reason attached.
        let down = Gate::Down {
            since: Instant::now(),
            why: "administratively down (IFF_UP is clear)".into(),
        }
        .describe();
        assert!(down.contains("IFF_UP"), "{down}");
        assert!(
            Gate::Unknown {
                why: "no such file".into()
            }
            .describe()
            .contains("no such file")
        );
    }
}
