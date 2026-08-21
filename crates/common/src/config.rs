//! The configuration grammar, and the parser for it.
//!
//! filterframe's configuration is a line-based grammar rather than YAML or
//! TOML, matching packetframe. Two properties earn that choice: a parse error
//! can cite the exact source line an operator is looking at, and the shipped
//! reference config can carry a comment above every directive explaining its
//! default, its reload semantics, and why it exists — which makes the config
//! file a primary document rather than a sample to be copied blindly.
//!
//! The parser here is deliberately **pure**: it turns a `&str` into a `Config`
//! and touches no filesystem, no network, and no clock. Everything that needs
//! the world — checking that a state directory is writable, that a peer address
//! is routable — lives in `preflight`, so that parsing can be exercised
//! exhaustively in unit tests and on a developer laptop that is not a filter
//! node.
//!
//! Unknown directives are fatal. A typo must stop the daemon at load rather
//! than silently changing behaviour during an incident.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use serde::Serialize;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a configuration could not be loaded.
///
/// Variants exist to drive a decision, not to carry a string: `Io` means the
/// operator named a path that is not there, `Parse` means they can be pointed
/// at a line, and the duplicate variants mean the file is internally
/// inconsistent in a way no line number alone would explain.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("line {line}: {message}")]
    Parse { line: usize, message: String },

    #[error("line {line}: duplicate `{section}` section; it may appear only once")]
    DuplicateSection { line: usize, section: &'static str },

    #[error("line {line}: duplicate {kind} `{name}`")]
    DuplicateNamed {
        line: usize,
        kind: &'static str,
        name: String,
    },

    /// Cross-section rules that no single line is responsible for.
    #[error("configuration is inconsistent:\n{}", .0.join("\n"))]
    Invalid(Vec<String>),
}

impl ConfigError {
    fn parse(line: usize, message: impl Into<String>) -> Self {
        Self::Parse {
            line,
            message: message.into(),
        }
    }
}

type Result<T> = std::result::Result<T, ConfigError>;

// ---------------------------------------------------------------------------
// Small types
// ---------------------------------------------------------------------------

/// How much the daemon says.
///
/// `FromStr` and `as_str` are kept adjacent deliberately: when the parse
/// spelling and the display spelling live in separate functions they drift, and
/// the drift shows up as a config file that round-trips into a different file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

impl FromStr for LogLevel {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "unknown log level `{other}`; expected trace, debug, info, warn or error"
            )),
        }
    }
}

/// Whether the daemon may announce anything at all.
///
/// `Observe` runs the entire loop — polls the policy engine, computes desired
/// state, records what it would do — and makes no BGP call. It is the default
/// because it is how filterframe lands on a production filter node without a
/// bad night, and it is restart-only because flipping it live would bring real
/// sessions up underneath an already-computed desired set and announce the
/// whole thing in one step with nobody watching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Observe,
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

impl FromStr for Mode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!(
                "unknown mode `{other}`; expected observe or enforce"
            )),
        }
    }
}

/// Which BGP implementation carries the announcements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BgpMode {
    /// Drive an external GoBGP daemon over gRPC. The sessions outlive
    /// filterframe, so a restart is invisible to the routers.
    Gobgp,
    /// Speak BGP in-process. One less moving part, but the sessions die with
    /// the daemon.
    Embedded,
}

impl BgpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gobgp => "gobgp",
            Self::Embedded => "embedded",
        }
    }
}

impl FromStr for BgpMode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "gobgp" => Ok(Self::Gobgp),
            "embedded" => Ok(Self::Embedded),
            other => Err(format!(
                "unknown bgp mode `{other}`; expected gobgp or embedded"
            )),
        }
    }
}

/// What a peer is for. Checked against `allow-tier` so that a scrubber peer
/// configured to accept blackholes is refused at load rather than at 3am.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerRole {
    /// An upstream that carries traffic to us in normal operation.
    Transit,
    /// A scrubbing provider's route reflector.
    Scrubber,
    /// The local edge router, which learns our divert signal.
    Edge,
}

impl PeerRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transit => "transit",
            Self::Scrubber => "scrubber",
            Self::Edge => "edge",
        }
    }
}

impl FromStr for PeerRole {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "transit" => Ok(Self::Transit),
            "scrubber" => Ok(Self::Scrubber),
            "edge" => Ok(Self::Edge),
            other => Err(format!(
                "unknown peer role `{other}`; expected transit, scrubber or edge"
            )),
        }
    }
}

/// A mitigation mechanism.
///
/// `Ord` so that the planner can key a `BTreeMap` on `(Tier, IpNet)` and get a
/// stable iteration order — status output and log lines that reorder between
/// ticks are hard to diff during an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// Announce a host route with a blackhole community, dropping the attack
    /// upstream. Fast, and sacrifices the victim address.
    Rtbh,
    /// Announce the covering prefix to a scrubbing provider and signal the edge
    /// to stop advertising it to transit.
    Divert,
    /// Carry the divert signal toward the edge. A peer role rather than a
    /// decision a rule can reach.
    DivertSignal,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rtbh => "rtbh",
            Self::Divert => "divert",
            Self::DivertSignal => "divert-signal",
        }
    }
}

impl FromStr for Tier {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "rtbh" => Ok(Self::Rtbh),
            "divert" => Ok(Self::Divert),
            "divert-signal" => Ok(Self::DivertSignal),
            other => Err(format!(
                "unknown tier `{other}`; expected rtbh, divert or divert-signal"
            )),
        }
    }
}

/// What to do when the policy engine cannot be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyLoss {
    /// Keep converging on the last known set, letting each mitigation lapse at
    /// its own expiry. The default, and the only choice that cannot turn a
    /// policy-engine outage into a customer outage.
    Hold,
    /// Withdraw everything. Correct only where losing the policy engine means
    /// losing the reason to mitigate at all.
    Drain,
}

impl PolicyLoss {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hold => "hold",
            Self::Drain => "drain",
        }
    }
}

impl FromStr for PolicyLoss {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "hold" => Ok(Self::Hold),
            "drain" => Ok(Self::Drain),
            other => Err(format!(
                "unknown on-policy-loss `{other}`; expected hold or drain"
            )),
        }
    }
}

/// A BGP community, kept in the canonical textual form an operator would
/// recognise from a provider's documentation.
///
/// Stored parsed rather than as a string so that a malformed value fails at
/// config load. Rendered back in the same spelling so that `filterframe status`
/// and the provider's docs agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(untagged)]
pub enum Community {
    /// RFC 1997, `asn:value`. Cannot express an ASN above 65535.
    Standard { asn: u16, value: u16 },
    /// RFC 8092, `global:local1:local2`. Required for any 4-byte-ASN provider.
    Large {
        global: u32,
        local1: u32,
        local2: u32,
    },
    /// A reserved well-known value, spelled by name.
    ///
    /// Names rather than numbers on purpose: a mistyped `65535:665` reads as
    /// plausible in review, where `blackhoel` fails at config load.
    WellKnown(WellKnown),
}

/// Reserved RFC 1997 communities that have names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WellKnown {
    /// RFC 7999. The signal that says "drop this".
    Blackhole,
    NoExport,
    NoAdvertise,
    NoExportSubconfed,
}

impl WellKnown {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blackhole => "blackhole",
            Self::NoExport => "no-export",
            Self::NoAdvertise => "no-advertise",
            Self::NoExportSubconfed => "no-export-subconfed",
        }
    }

    /// The 32-bit wire value.
    pub fn value(self) -> u32 {
        match self {
            Self::Blackhole => 0xFFFF_029A,
            Self::NoExport => 0xFFFF_FF01,
            Self::NoAdvertise => 0xFFFF_FF02,
            Self::NoExportSubconfed => 0xFFFF_FF03,
        }
    }
}

impl FromStr for Community {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "blackhole" => return Ok(Self::WellKnown(WellKnown::Blackhole)),
            "no-export" => return Ok(Self::WellKnown(WellKnown::NoExport)),
            "no-advertise" => return Ok(Self::WellKnown(WellKnown::NoAdvertise)),
            "no-export-subconfed" => return Ok(Self::WellKnown(WellKnown::NoExportSubconfed)),
            _ => {}
        }

        let parts: Vec<&str> = s.split(':').collect();
        match parts.as_slice() {
            [a, v] => {
                let asn = a
                    .parse::<u16>()
                    .map_err(|_| format!("`{a}` is not a 16-bit ASN in community `{s}`"))?;
                let value = v
                    .parse::<u16>()
                    .map_err(|_| format!("`{v}` is not a 16-bit value in community `{s}`"))?;
                Ok(Self::Standard { asn, value })
            }
            [g, l1, l2] => Ok(Self::Large {
                global: g
                    .parse()
                    .map_err(|_| format!("`{g}` is not a 32-bit value in community `{s}`"))?,
                local1: l1
                    .parse()
                    .map_err(|_| format!("`{l1}` is not a 32-bit value in community `{s}`"))?,
                local2: l2
                    .parse()
                    .map_err(|_| format!("`{l2}` is not a 32-bit value in community `{s}`"))?,
            }),
            _ => Err(format!(
                "`{s}` is not a community; expected asn:value, global:local1:local2, \
                 or a well-known name (blackhole, no-export, no-advertise, no-export-subconfed)"
            )),
        }
    }
}

impl std::fmt::Display for Community {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Standard { asn, value } => write!(f, "{asn}:{value}"),
            Self::Large {
                global,
                local1,
                local2,
            } => write!(f, "{global}:{local1}:{local2}"),
            Self::WellKnown(w) => f.write_str(w.as_str()),
        }
    }
}

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

/// Defaults are named constants rather than literals in `impl Default`, so that
/// the reference config and the code cannot disagree about what "unset" means.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/filterframe";
/// Two seconds against the reference policy engine's own thirty-second
/// reconcile tick: filterframe is never the slow half of the pair, and one
/// request every two seconds is negligible against a shared rate limit.
pub const DEFAULT_TICK_INTERVAL: Duration = Duration::from_secs(2);
/// A converge step that has not returned by this point is reported degraded and
/// its slice of desired state waits for the next tick. This bounds *returning*,
/// not finishing — a blocked loop stops answering SIGTERM.
pub const DEFAULT_CONVERGE_DEADLINE: Duration = Duration::from_secs(2);
/// Three consecutive failed polls at the default tick is six seconds of grace,
/// which covers a policy-engine restart without declaring the source lost.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;
/// Long enough to survive a policy-engine deployment, short enough that an
/// operator paged about it can still act before anything is retired.
pub const DEFAULT_POLICY_LOSS_GRACE: Duration = Duration::from_secs(900);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_HOLD_TIME: Duration = Duration::from_secs(90);
pub const DEFAULT_CONNECT_RETRY: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalConfig {
    pub node_id: String,
    pub state_dir: PathBuf,
    pub metrics_textfile: Option<PathBuf>,
    pub log_level: LogLevel,
    pub mode: Mode,
    #[serde(with = "duration_secs")]
    pub tick_interval: Duration,
    #[serde(with = "duration_secs")]
    pub converge_deadline: Duration,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            node_id: String::new(),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            metrics_textfile: None,
            log_level: LogLevel::Info,
            mode: Mode::Observe,
            tick_interval: DEFAULT_TICK_INTERVAL,
            converge_deadline: DEFAULT_CONVERGE_DEADLINE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySourceConfig {
    pub url: String,
    pub token_file: Option<PathBuf>,
    pub pop: Option<String>,
    #[serde(with = "duration_secs")]
    pub request_timeout: Duration,
    pub failure_threshold: u32,
    pub on_policy_loss: PolicyLoss,
    #[serde(with = "duration_secs")]
    pub policy_loss_grace: Duration,
    pub ca_file: Option<PathBuf>,
}

impl Default for PolicySourceConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            token_file: None,
            pop: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            on_policy_loss: PolicyLoss::Hold,
            policy_loss_grace: DEFAULT_POLICY_LOSS_GRACE,
            ca_file: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BgpConfig {
    pub mode: BgpMode,
    pub local_as: u32,
    pub router_id: Option<Ipv4Addr>,
    #[serde(with = "duration_secs")]
    pub hold_time: Duration,
    #[serde(with = "duration_secs")]
    pub connect_retry: Duration,
    pub grpc_endpoint: Option<String>,
    /// The authority boundary. filterframe refuses to announce anything not
    /// covered by one of these, at load and again at every converge step.
    /// Without it, a confused or compromised policy engine could have this node
    /// announce space it does not hold.
    pub originate: Vec<IpNet>,
    /// Provenance tag on every path filterframe originates, so that a restarted
    /// daemon can tell its own orphans from another controller's paths in the
    /// same RIB, and never withdraw what is not its own.
    pub origin_community: Option<Community>,
}

impl Default for BgpConfig {
    fn default() -> Self {
        Self {
            mode: BgpMode::Gobgp,
            local_as: 0,
            router_id: None,
            hold_time: DEFAULT_HOLD_TIME,
            connect_retry: DEFAULT_CONNECT_RETRY,
            grpc_endpoint: None,
            originate: Vec::new(),
            origin_community: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerSection {
    pub name: String,
    pub role: Option<PeerRole>,
    pub address: Option<IpAddr>,
    pub remote_as: Option<u32>,
    pub communities: Vec<Community>,
    pub allow_tiers: Vec<Tier>,
    pub multihop: Option<u8>,
    pub line: usize,
}

impl PeerSection {
    fn new(name: String, line: usize) -> Self {
        Self {
            name,
            role: None,
            address: None,
            remote_as: None,
            communities: Vec::new(),
            allow_tiers: Vec::new(),
            multihop: None,
            line,
        }
    }
}

/// One fact a tier rule can test.
///
/// A closed set of typed facts rather than an expression language: an operator
/// should be able to read a rule aloud and predict what it does, and every fact
/// here is one filterframe can actually obtain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "fact", content = "value")]
pub enum Fact {
    Action(String),
    Vector(String),
    Customer(String),
    #[serde(with = "duration_secs")]
    AgeAtLeast(Duration),
    #[serde(with = "duration_secs")]
    AgeAtMost(Duration),
    BpsAtLeast(u64),
    Acknowledged(bool),
}

/// A first-match-wins rule mapping a mitigation to a tier.
///
/// `tier: None` is an explicit refusal — the way to carve an exception out of a
/// broader rule below it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TierRule {
    pub tier: Option<Tier>,
    pub facts: Vec<Fact>,
    pub line: usize,
}

/// A module's directives, left uninterpreted here.
///
/// `common` deliberately does not know what `rtbh` or `scrub-divert` accept:
/// each module validates its own section, so adding a module does not mean
/// editing the shared parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleSection {
    pub name: String,
    pub directives: Vec<RawDirective>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawDirective {
    pub key: String,
    pub args: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Config {
    pub global: GlobalConfig,
    pub policy_source: PolicySourceConfig,
    pub bgp: BgpConfig,
    pub peers: Vec<PeerSection>,
    pub tier_rules: Vec<TierRule>,
    pub modules: Vec<ModuleSection>,
}

/// Serialize a `Duration` as whole seconds, so a status dump reads `90` rather
/// than `{ secs: 90, nanos: 0 }`.
mod duration_secs {
    use serde::Serializer;
    use std::time::Duration;

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(d.as_secs())
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Which section subsequent directives belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cursor {
    None,
    Global,
    PolicySource,
    Bgp,
    Peer(usize),
    Module(usize),
}

impl Config {
    /// Read and parse a configuration file.
    pub fn from_file(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let text = std::fs::read_to_string(&path).map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Parse a configuration from text.
    ///
    /// Pure: no filesystem, no clock, no network. Cross-section rules that a
    /// single line cannot be blamed for run in [`Config::validate`], which this
    /// calls last.
    pub fn parse(input: &str) -> Result<Self> {
        let mut cfg = Config::default();
        let mut cursor = Cursor::None;
        let mut seen_global = false;
        let mut seen_policy = false;
        let mut seen_bgp = false;

        for (idx, raw) in input.lines().enumerate() {
            let line = idx + 1;
            let text = strip_comment(raw).trim();
            if text.is_empty() {
                continue;
            }

            let mut tokens = text.split_whitespace();
            let head = tokens.next().expect("non-empty after trim");
            let rest: Vec<&str> = tokens.collect();

            match head {
                "global" => {
                    require_no_args(line, "global", &rest)?;
                    if seen_global {
                        return Err(ConfigError::DuplicateSection {
                            line,
                            section: "global",
                        });
                    }
                    seen_global = true;
                    cursor = Cursor::Global;
                }
                "policy-source" => {
                    require_no_args(line, "policy-source", &rest)?;
                    if seen_policy {
                        return Err(ConfigError::DuplicateSection {
                            line,
                            section: "policy-source",
                        });
                    }
                    seen_policy = true;
                    cursor = Cursor::PolicySource;
                }
                "bgp" => {
                    require_no_args(line, "bgp", &rest)?;
                    if seen_bgp {
                        return Err(ConfigError::DuplicateSection {
                            line,
                            section: "bgp",
                        });
                    }
                    seen_bgp = true;
                    cursor = Cursor::Bgp;
                }
                "peer" => {
                    let name = one_arg(line, "peer", &rest)?;
                    if let Some(prev) = cfg.peers.iter().find(|p| p.name == name) {
                        let _ = prev;
                        return Err(ConfigError::DuplicateNamed {
                            line,
                            kind: "peer",
                            name,
                        });
                    }
                    cfg.peers.push(PeerSection::new(name, line));
                    cursor = Cursor::Peer(cfg.peers.len() - 1);
                }
                "module" => {
                    let name = one_arg(line, "module", &rest)?;
                    if cfg.modules.iter().any(|m| m.name == name) {
                        return Err(ConfigError::DuplicateNamed {
                            line,
                            kind: "module",
                            name,
                        });
                    }
                    cfg.modules.push(ModuleSection {
                        name,
                        directives: Vec::new(),
                        line,
                    });
                    cursor = Cursor::Module(cfg.modules.len() - 1);
                }
                _ => match cursor {
                    Cursor::None => {
                        return Err(ConfigError::parse(
                            line,
                            format!(
                                "`{head}` appears before any section header; \
                                 expected one of global, policy-source, bgp, peer <name>, module <name>"
                            ),
                        ));
                    }
                    Cursor::Global => parse_global(&mut cfg, line, head, &rest)?,
                    Cursor::PolicySource => parse_policy_source(&mut cfg, line, head, &rest)?,
                    Cursor::Bgp => parse_bgp(&mut cfg, line, head, &rest)?,
                    Cursor::Peer(i) => parse_peer(&mut cfg.peers[i], line, head, &rest)?,
                    Cursor::Module(i) => cfg.modules[i].directives.push(RawDirective {
                        key: head.to_string(),
                        args: rest.iter().map(|s| s.to_string()).collect(),
                        line,
                    }),
                },
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Cross-section rules, each of which refuses at load rather than at 3am.
    ///
    /// Separate from `parse` so it can be exercised against a hand-built
    /// `Config` in tests without going through the grammar.
    pub fn validate(&self) -> Result<()> {
        let mut errors = Vec::new();

        if self.global.node_id.is_empty() {
            errors.push("global: `node-id` is required".to_string());
        }
        if self.policy_source.url.is_empty() {
            errors.push("policy-source: `url` is required".to_string());
        } else if !self.policy_source.url.starts_with("https://")
            && !self.policy_source.url.starts_with("http://")
        {
            errors.push(format!(
                "policy-source: `url` must be http:// or https://, got `{}`",
                self.policy_source.url
            ));
        }
        if self.bgp.local_as == 0 {
            errors.push("bgp: `local-as` is required".to_string());
        }
        if self.bgp.mode == BgpMode::Gobgp && self.bgp.grpc_endpoint.is_none() {
            errors.push(
                "bgp: `grpc-endpoint` is required when `mode gobgp` (it is where the \
                 GoBGP sidecar listens)"
                    .to_string(),
            );
        }
        if self.bgp.originate.is_empty() {
            errors.push(
                "bgp: at least one `originate-prefix` is required; it is the authority \
                 boundary, and without it filterframe would announce whatever it was told to"
                    .to_string(),
            );
        }

        // Peers: a missing field here is a session that silently never comes up.
        let mut addresses = HashSet::new();
        for p in &self.peers {
            let ctx = format!("peer {} (line {})", p.name, p.line);
            let Some(role) = p.role else {
                errors.push(format!("{ctx}: `role` is required"));
                continue;
            };
            if p.address.is_none() {
                errors.push(format!("{ctx}: `address` is required"));
            }
            if p.remote_as.is_none() {
                errors.push(format!("{ctx}: `remote-as` is required"));
            }
            if let Some(addr) = p.address
                && !addresses.insert(addr)
            {
                errors.push(format!("{ctx}: duplicate peer address {addr}"));
            }

            for tier in &p.allow_tiers {
                // Which role can serve which tier. Spelled out rather than
                // inferred, so that adding a tier forces a decision here
                // instead of silently defaulting to "any peer will do".
                let ok = matches!(
                    (role, tier),
                    (PeerRole::Transit, Tier::Rtbh)
                        | (PeerRole::Scrubber, Tier::Divert)
                        | (PeerRole::Edge, Tier::DivertSignal)
                );
                if !ok {
                    errors.push(format!(
                        "{ctx}: role `{}` cannot serve tier `{}`; \
                         rtbh needs a transit peer, divert a scrubber, divert-signal an edge",
                        role.as_str(),
                        tier.as_str()
                    ));
                }
            }

            if p.allow_tiers.contains(&Tier::Rtbh)
                && !p.communities.iter().any(|c| {
                    matches!(c, Community::WellKnown(WellKnown::Blackhole))
                        || matches!(c, Community::Standard { .. } | Community::Large { .. })
                })
            {
                errors.push(format!(
                    "{ctx}: allows tier `rtbh` but declares no `community`; a blackhole \
                     announced without one is just a host route, forwarded normally"
                ));
            }
        }

        // A tier a rule can select but no peer can serve is a rule that fires
        // into nothing. Better to say so now than to watch it not work.
        for rule in &self.tier_rules {
            let Some(tier) = rule.tier else { continue };
            if !self.peers.iter().any(|p| p.allow_tiers.contains(&tier)) {
                errors.push(format!(
                    "line {}: tier-rule selects `{}` but no peer allows that tier",
                    rule.line,
                    tier.as_str()
                ));
            }
        }

        // An unconditional rule shadows everything after it.
        if let Some(pos) = self.tier_rules.iter().position(|r| r.facts.is_empty())
            && pos + 1 < self.tier_rules.len()
        {
            errors.push(format!(
                "line {}: this tier-rule has no `when` clause, so it matches everything and \
                 the {} rule(s) after it can never fire",
                self.tier_rules[pos].line,
                self.tier_rules.len() - pos - 1
            ));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(errors))
        }
    }

    /// Whether a reload may move a running daemon from `self` to `new`.
    ///
    /// Pure over two values so the rule is testable without a running daemon.
    /// Refusals name the directive, because "restart required" without saying
    /// which line caused it is the least useful message a daemon can emit.
    pub fn restart_only_delta(&self, new: &Config) -> std::result::Result<(), String> {
        if self.global.mode != new.global.mode {
            return Err(format!(
                "`mode` cannot change on reload ({} -> {}): switching to enforce would announce \
                 an already-computed desired set in one step. Restart instead.",
                self.global.mode.as_str(),
                new.global.mode.as_str()
            ));
        }
        if self.global.state_dir != new.global.state_dir {
            return Err("`state-dir` cannot change on reload; the journal is already open".into());
        }
        if self.global.node_id != new.global.node_id {
            return Err(
                "`node-id` cannot change on reload; it is baked into metrics labels".into(),
            );
        }
        if self.bgp != new.bgp {
            return Err(
                "the `bgp` section cannot change on reload; sessions and the authority \
                 boundary are bound at start"
                    .into(),
            );
        }
        let old_peers: Vec<&String> = self.peers.iter().map(|p| &p.name).collect();
        let new_peers: Vec<&String> = new.peers.iter().map(|p| &p.name).collect();
        if old_peers != new_peers {
            return Err(
                "peers cannot be added or removed on reload; session bring-up happens at \
                 start. Restart instead."
                    .into(),
            );
        }
        for (a, b) in self.peers.iter().zip(new.peers.iter()) {
            if a.address != b.address || a.remote_as != b.remote_as || a.role != b.role {
                return Err(format!(
                    "peer `{}`: address, remote-as and role cannot change on reload",
                    a.name
                ));
            }
        }
        // Module sections are bound at start. Each module parses its own section
        // once, into its own state, and the reload path replaces only the shared
        // `Config` — so accepting an edit here would report "OK reloaded" while
        // the module went on using the values it started with.
        //
        // Refused rather than applied because applying it means rebuilding a
        // module, and a module's state *is* its damping: every dwell, every
        // hold clock and every ceiling would restart at once, mid-incident,
        // which is a worse surprise than being told to restart. The two
        // directives that make this urgent are `never-blackhole` — the fastest
        // lever during a mistaken mitigation — and `divertible-prefix`, where a
        // silent no-op splits the planner's view from the module's and every
        // affected diversion is refused as not-divertible until a restart.
        if !modules_equivalent(&self.modules, &new.modules) {
            let changed = module_delta(&self.modules, &new.modules);
            return Err(format!(
                "module sections cannot change on reload ({changed}); each module parses \
                 its section once at start, and its damping clocks are that state. \
                 Restart instead."
            ));
        }
        Ok(())
    }
}

/// Refuse a directive this build parses but does not act on.
///
/// The alternative — accept it and ignore it — is strictly worse than a typo.
/// A typo is caught by `unknown_directive`; a directive that is *accepted* and
/// inert leaves an operator believing a guard is in force. `ca-file` was the
/// sharp end of that: a private CA named here and never installed reads as
/// pinned TLS while the connection validates against the system trust store.
///
/// These come back as the feature lands. Until then the refusal names the thing
/// that actually does the job, where there is one.
fn not_yet_honoured(line: usize, key: &str, why: &str) -> ConfigError {
    ConfigError::parse(
        line,
        format!(
            "`{key}` is not honoured by this version, and accepting it would leave you \
             believing it was: {why}. Remove it"
        ),
    )
}

/// One module section reduced to what it actually means: a name and a
/// line-number-free, order-free view of its directives.
type ModuleShape = (String, Vec<(String, Vec<String>)>);

/// A module section's directives, without their source lines and in a stable
/// order.
///
/// Order within a section is not semantic — every module reads its directives by
/// key — and the line each one sat on is not either.
fn module_body(m: &ModuleSection) -> Vec<(String, Vec<String>)> {
    let mut d: Vec<_> = m
        .directives
        .iter()
        .map(|x| (x.key.clone(), x.args.clone()))
        .collect();
    d.sort();
    d
}

fn module_shapes(v: &[ModuleSection]) -> Vec<ModuleShape> {
    let mut s: Vec<ModuleShape> = v.iter().map(|m| (m.name.clone(), module_body(m))).collect();
    s.sort();
    s
}

/// Whether two module lists say the same thing.
///
/// Compared on *content*, never with `==`: `ModuleSection` and `RawDirective`
/// both carry their source line, so a plain equality check calls a module
/// changed whenever an unrelated edit higher up the file shifts it down — which
/// would refuse a `log-level` reload for having moved a `module` block.
fn modules_equivalent(old: &[ModuleSection], new: &[ModuleSection]) -> bool {
    module_shapes(old) == module_shapes(new)
}

/// Name which module sections differ, so the refusal says what to look at.
///
/// A refusal an operator has to diff by hand is a refusal they will work around.
fn module_delta(old: &[ModuleSection], new: &[ModuleSection]) -> String {
    let names = |v: &[ModuleSection]| -> Vec<String> {
        let mut n: Vec<String> = v.iter().map(|m| m.name.clone()).collect();
        n.sort();
        n
    };
    if names(old) != names(new) {
        return format!(
            "modules were added or removed: {} -> {}",
            names(old).join(", "),
            names(new).join(", ")
        );
    }
    // Same content comparison as `modules_equivalent`, for the same reason: a
    // shifted line number is not an edit.
    let mut edited: Vec<&str> = new
        .iter()
        .filter(|n| {
            old.iter()
                .find(|o| o.name == n.name)
                .is_none_or(|o| module_body(o) != module_body(n))
        })
        .map(|n| n.name.as_str())
        .collect();
    edited.sort_unstable();
    match edited.as_slice() {
        [] => "the sections were reordered".to_string(),
        one => format!("edited: module {}", one.join(", module ")),
    }
}

// ---------------------------------------------------------------------------
// Per-section directive parsing
// ---------------------------------------------------------------------------

fn parse_global(cfg: &mut Config, line: usize, key: &str, args: &[&str]) -> Result<()> {
    match key {
        "node-id" => cfg.global.node_id = one_arg(line, key, args)?,
        "state-dir" => cfg.global.state_dir = PathBuf::from(one_arg(line, key, args)?),
        "metrics-textfile" => {
            cfg.global.metrics_textfile = Some(PathBuf::from(one_arg(line, key, args)?))
        }
        "log-level" => cfg.global.log_level = parse_enum(line, key, args)?,
        "mode" => cfg.global.mode = parse_enum(line, key, args)?,
        "tick-interval" => cfg.global.tick_interval = parse_duration_arg(line, key, args)?,
        "converge-deadline" => {
            return Err(not_yet_honoured(line, key, "nothing bounds a tick yet"));
        }
        "tier-rule" => cfg.tier_rules.push(parse_tier_rule(line, args)?),
        other => return Err(unknown_directive(line, "global", other)),
    }
    Ok(())
}

fn parse_policy_source(cfg: &mut Config, line: usize, key: &str, args: &[&str]) -> Result<()> {
    let p = &mut cfg.policy_source;
    match key {
        "url" => p.url = one_arg(line, key, args)?,
        "token-file" => p.token_file = Some(PathBuf::from(one_arg(line, key, args)?)),
        "pop" => p.pop = Some(one_arg(line, key, args)?),
        "request-timeout" => p.request_timeout = parse_duration_arg(line, key, args)?,
        "failure-threshold" => {
            return Err(not_yet_honoured(
                line,
                key,
                "a failed poll already holds every engagement, and nothing counts \
                 consecutive failures toward a different behaviour",
            ));
        }
        "on-policy-loss" => {
            // `hold` is what the daemon does, and the only thing it can do while
            // the additive-only invariant stands. Accepting the word is honest;
            // accepting `drain` would not be.
            let chosen: PolicyLoss = parse_enum(line, key, args)?;
            if chosen != PolicyLoss::Hold {
                return Err(ConfigError::parse(
                    line,
                    "`on-policy-loss drain` is not implemented: filterframe only ever adds \
                     BGP objects, and withdrawing everything because a policy engine is \
                     unreachable is the failure the whole design exists to prevent. \
                     Use `hold`, and bound it with the rtbh module's `max-lifetime`",
                ));
            }
            p.on_policy_loss = chosen;
        }
        "policy-loss-grace" => {
            return Err(not_yet_honoured(
                line,
                key,
                "the ceiling on holding is per-module — see the rtbh module's \
                 `max-lifetime`",
            ));
        }
        "ca-file" => p.ca_file = Some(PathBuf::from(one_arg(line, key, args)?)),
        other => return Err(unknown_directive(line, "policy-source", other)),
    }
    Ok(())
}

fn parse_bgp(cfg: &mut Config, line: usize, key: &str, args: &[&str]) -> Result<()> {
    let b = &mut cfg.bgp;
    match key {
        "mode" => b.mode = parse_enum(line, key, args)?,
        "local-as" => b.local_as = parse_scalar(line, key, args)?,
        "router-id" => b.router_id = Some(parse_scalar(line, key, args)?),
        "hold-time" => b.hold_time = parse_duration_arg(line, key, args)?,
        "connect-retry" => b.connect_retry = parse_duration_arg(line, key, args)?,
        "grpc-endpoint" => b.grpc_endpoint = Some(one_arg(line, key, args)?),
        "originate-prefix" => b.originate.push(parse_scalar(line, key, args)?),
        "origin-community" => b.origin_community = Some(parse_scalar(line, key, args)?),
        other => return Err(unknown_directive(line, "bgp", other)),
    }
    Ok(())
}

fn parse_peer(peer: &mut PeerSection, line: usize, key: &str, args: &[&str]) -> Result<()> {
    match key {
        "role" => peer.role = Some(parse_enum(line, key, args)?),
        "address" => peer.address = Some(parse_scalar(line, key, args)?),
        "remote-as" => peer.remote_as = Some(parse_scalar(line, key, args)?),
        "multihop" => peer.multihop = Some(parse_scalar(line, key, args)?),
        "community" => peer.communities.push(parse_scalar(line, key, args)?),
        "allow-tier" => {
            let tier: Tier = parse_enum(line, key, args)?;
            if !peer.allow_tiers.contains(&tier) {
                peer.allow_tiers.push(tier);
            }
        }
        other => return Err(unknown_directive(line, "peer", other)),
    }
    Ok(())
}

/// `tier-rule <tier|none> [when <fact> <value> [and <fact> <value>]...]`
fn parse_tier_rule(line: usize, args: &[&str]) -> Result<TierRule> {
    let Some((head, rest)) = args.split_first() else {
        return Err(ConfigError::parse(
            line,
            "`tier-rule` needs a tier: rtbh, divert or none",
        ));
    };

    let tier = if *head == "none" {
        None
    } else {
        Some(
            head.parse::<Tier>()
                .map_err(|e| ConfigError::parse(line, e))?,
        )
    };

    let mut facts = Vec::new();
    if !rest.is_empty() {
        if rest[0] != "when" {
            return Err(ConfigError::parse(
                line,
                format!("expected `when` after the tier, found `{}`", rest[0]),
            ));
        }
        // `when a b and c d` -> pairs separated by `and`.
        for clause in rest[1..].split(|t| *t == "and") {
            match clause {
                [fact, value] => facts.push(parse_fact(line, fact, value)?),
                [] => {
                    return Err(ConfigError::parse(
                        line,
                        "empty clause; `and` must join two conditions",
                    ));
                }
                other => {
                    return Err(ConfigError::parse(
                        line,
                        format!(
                            "each condition is `<fact> <value>`, found {} token(s): {}",
                            other.len(),
                            other.join(" ")
                        ),
                    ));
                }
            }
        }
    }

    Ok(TierRule { tier, facts, line })
}

fn parse_fact(line: usize, fact: &str, value: &str) -> Result<Fact> {
    Ok(match fact {
        "action" => Fact::Action(value.to_string()),
        "vector" => Fact::Vector(value.to_string()),
        "customer" => Fact::Customer(value.to_string()),
        "age-at-least" => {
            Fact::AgeAtLeast(parse_duration(value).map_err(|e| ConfigError::parse(line, e))?)
        }
        "age-at-most" => {
            Fact::AgeAtMost(parse_duration(value).map_err(|e| ConfigError::parse(line, e))?)
        }
        "bps-at-least" => {
            Fact::BpsAtLeast(parse_bps(value).map_err(|e| ConfigError::parse(line, e))?)
        }
        "acknowledged" => Fact::Acknowledged(match value {
            "true" => true,
            "false" => false,
            other => {
                return Err(ConfigError::parse(
                    line,
                    format!("`acknowledged` takes true or false, found `{other}`"),
                ));
            }
        }),
        other => {
            return Err(ConfigError::parse(
                line,
                format!(
                    "unknown fact `{other}`; expected action, vector, customer, age-at-least, \
                     age-at-most, bps-at-least or acknowledged"
                ),
            ));
        }
    })
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Strip an end-of-line comment.
///
/// There is no escape for `#`, and no directive value has needed one. If that
/// ever changes, quoting is the answer, not backslashes.
fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(i) => &line[..i],
        None => line,
    }
}

fn require_no_args(line: usize, key: &str, args: &[&str]) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::parse(
            line,
            format!("`{key}` is a section header and takes no arguments"),
        ))
    }
}

fn one_arg(line: usize, key: &str, args: &[&str]) -> Result<String> {
    match args {
        [v] => Ok((*v).to_string()),
        [] => Err(ConfigError::parse(line, format!("`{key}` needs a value"))),
        _ => Err(ConfigError::parse(
            line,
            format!(
                "`{key}` takes exactly one value, found {}; there is no line continuation \
                 in this grammar",
                args.len()
            ),
        )),
    }
}

fn parse_scalar<T>(line: usize, key: &str, args: &[&str]) -> Result<T>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let raw = one_arg(line, key, args)?;
    raw.parse::<T>()
        .map_err(|e| ConfigError::parse(line, format!("`{key}`: {e}")))
}

fn parse_enum<T>(line: usize, key: &str, args: &[&str]) -> Result<T>
where
    T: FromStr<Err = String>,
{
    let raw = one_arg(line, key, args)?;
    raw.parse::<T>()
        .map_err(|e| ConfigError::parse(line, format!("`{key}`: {e}")))
}

fn parse_duration_arg(line: usize, key: &str, args: &[&str]) -> Result<Duration> {
    let raw = one_arg(line, key, args)?;
    parse_duration(&raw).map_err(|e| ConfigError::parse(line, format!("`{key}`: {e}")))
}

/// Accept `30s`, `5m`, `2h`, `500ms`, or a bare number of seconds.
///
/// The error names every accepted form, because a rejected duration is usually
/// a unit the operator assumed rather than a typo.
pub fn parse_duration(s: &str) -> std::result::Result<Duration, String> {
    let bad = || {
        format!(
            "`{s}` is not a duration; expected forms like 500ms, 30s, 5m, 2h, or a bare number of seconds"
        )
    };

    if let Some(v) = s.strip_suffix("ms") {
        return v
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|_| bad());
    }
    for (suffix, mult) in [("s", 1u64), ("m", 60), ("h", 3600)] {
        if let Some(v) = s.strip_suffix(suffix) {
            return v
                .parse::<u64>()
                .map(|n| Duration::from_secs(n * mult))
                .map_err(|_| bad());
        }
    }
    s.parse::<u64>().map(Duration::from_secs).map_err(|_| bad())
}

/// Accept `1500mbps`, `2gbps`, `900kbps`, or a bare bits-per-second figure.
///
/// Decimal multiples, not binary: network rates are quoted in decimal
/// everywhere an operator will have read this number.
pub fn parse_bps(s: &str) -> std::result::Result<u64, String> {
    let bad = || {
        format!(
            "`{s}` is not a bit rate; expected forms like 900kbps, 1500mbps, 2gbps, or a bare bits-per-second figure"
        )
    };

    for (suffix, mult) in [
        ("gbps", 1_000_000_000u64),
        ("mbps", 1_000_000),
        ("kbps", 1_000),
        ("bps", 1),
    ] {
        if let Some(v) = s.strip_suffix(suffix) {
            return v.parse::<u64>().map(|n| n * mult).map_err(|_| bad());
        }
    }
    s.parse::<u64>().map_err(|_| bad())
}

fn unknown_directive(line: usize, section: &str, key: &str) -> ConfigError {
    ConfigError::parse(
        line,
        format!("unknown directive `{key}` in section `{section}`"),
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal configuration that passes validation, for tests that care
    /// about one directive rather than the whole file.
    const MINIMAL: &str = r#"
global
  node-id test1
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

    fn parse_ok(s: &str) -> Config {
        Config::parse(s).expect("expected this configuration to parse")
    }

    fn parse_err(s: &str) -> ConfigError {
        Config::parse(s).expect_err("expected this configuration to be rejected")
    }

    // -- the reference config ------------------------------------------------

    /// The shipped `conf/example.conf` is a primary document, and a document
    /// that does not parse is worse than no document. This is the test that
    /// keeps it honest as the grammar grows.
    #[test]
    fn reference_config_parses() {
        let text = include_str!("../../../conf/example.conf");
        let cfg = Config::parse(text).expect("conf/example.conf must parse");

        assert_eq!(cfg.global.node_id, "filter1");
        assert_eq!(cfg.global.mode, Mode::Observe, "must ship in observe mode");
        assert_eq!(cfg.bgp.mode, BgpMode::Gobgp);
        assert_eq!(cfg.bgp.local_as, 64512);
        assert_eq!(cfg.bgp.originate.len(), 2, "one v4 and one v6 prefix");
        assert_eq!(cfg.peers.len(), 6);
        assert_eq!(cfg.modules.len(), 2);
        assert!(!cfg.tier_rules.is_empty());
    }

    /// The example ships in observe mode, and it must stay that way: copying it
    /// and uncommenting nothing should not announce anything.
    #[test]
    fn reference_config_is_safe_by_default() {
        let cfg = parse_ok(include_str!("../../../conf/example.conf"));
        assert_eq!(cfg.global.mode, Mode::Observe);
        assert_eq!(cfg.policy_source.on_policy_loss, PolicyLoss::Hold);
    }

    // -- structure -----------------------------------------------------------

    #[test]
    fn minimal_config_parses_and_validates() {
        let cfg = parse_ok(MINIMAL);
        assert_eq!(cfg.global.node_id, "test1");
        assert_eq!(cfg.global.tick_interval, DEFAULT_TICK_INTERVAL);
        assert_eq!(cfg.global.mode, Mode::Observe, "observe is the default");
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let cfg = parse_ok(
            r#"
# leading comment
global
  node-id test1   # trailing comment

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
"#,
        );
        assert_eq!(cfg.global.node_id, "test1");
    }

    #[test]
    fn directive_before_any_section_is_rejected_with_its_line() {
        let err = parse_err("node-id orphan\nglobal\n");
        match err {
            ConfigError::Parse { line, ref message } => {
                assert_eq!(line, 1);
                assert!(message.contains("before any section"), "{message}");
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn unknown_directive_is_fatal_and_names_the_section() {
        let err = parse_err("global\n  node-id t\n  nonsense yes\n");
        match err {
            ConfigError::Parse { line, ref message } => {
                assert_eq!(line, 3);
                assert!(message.contains("nonsense"), "{message}");
                assert!(message.contains("global"), "{message}");
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_singleton_section_is_rejected() {
        let err = parse_err("global\n  node-id a\nglobal\n");
        assert!(matches!(
            err,
            ConfigError::DuplicateSection {
                line: 3,
                section: "global"
            }
        ));
    }

    #[test]
    fn duplicate_peer_name_is_rejected() {
        let err = parse_err("peer a\n  role transit\npeer a\n");
        match err {
            ConfigError::DuplicateNamed {
                line,
                kind,
                ref name,
            } => {
                assert_eq!((line, kind, name.as_str()), (3, "peer", "a"));
            }
            other => panic!("expected a duplicate-name error, got {other:?}"),
        }
    }

    #[test]
    fn section_header_rejects_arguments() {
        let err = parse_err("global extra\n");
        match err {
            ConfigError::Parse { line, ref message } => {
                assert_eq!(line, 1);
                assert!(message.contains("takes no arguments"), "{message}");
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    /// There is no line continuation in this grammar, so a directive given two
    /// values is a mistake — and the message says why rather than just
    /// counting.
    #[test]
    fn extra_tokens_are_rejected_with_an_explanation() {
        let err = parse_err("global\n  node-id one two\n");
        match err {
            ConfigError::Parse { ref message, .. } => {
                assert!(message.contains("line continuation"), "{message}");
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn module_directives_are_captured_uninterpreted() {
        let cfg = parse_ok(&format!("{MINIMAL}\nmodule rtbh\n  whatever 1 2 3\n"));
        let m = &cfg.modules[0];
        assert_eq!(m.name, "rtbh");
        assert_eq!(m.directives[0].key, "whatever");
        assert_eq!(m.directives[0].args, vec!["1", "2", "3"]);
    }

    // -- scalars -------------------------------------------------------------

    #[test]
    fn durations_accept_every_documented_form() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("45").unwrap(), Duration::from_secs(45));
    }

    #[test]
    fn duration_error_names_the_accepted_forms() {
        let e = parse_duration("30 seconds").unwrap_err();
        assert!(e.contains("500ms"), "{e}");
        assert!(e.contains("2h"), "{e}");
    }

    #[test]
    fn bit_rates_are_decimal_not_binary() {
        assert_eq!(parse_bps("1500mbps").unwrap(), 1_500_000_000);
        assert_eq!(parse_bps("2gbps").unwrap(), 2_000_000_000);
        assert_eq!(parse_bps("900kbps").unwrap(), 900_000);
        assert_eq!(parse_bps("1000").unwrap(), 1000);
    }

    // -- communities ---------------------------------------------------------

    #[test]
    fn communities_round_trip_through_their_canonical_spelling() {
        for s in [
            "65535:666",
            "64512:1",
            "4200000000:666:0",
            "blackhole",
            "no-export",
        ] {
            let c: Community = s.parse().unwrap();
            assert_eq!(c.to_string(), s, "round trip failed for {s}");
        }
    }

    #[test]
    fn well_known_community_values_match_their_rfcs() {
        assert_eq!(WellKnown::Blackhole.value(), 0xFFFF_029A, "RFC 7999");
        assert_eq!(WellKnown::NoExport.value(), 0xFFFF_FF01);
        assert_eq!(WellKnown::NoAdvertise.value(), 0xFFFF_FF02);
    }

    /// The reason communities are names rather than numbers: a typo in a
    /// well-known name fails at load, where a typo in `65535:665` would not.
    #[test]
    fn misspelled_well_known_community_is_rejected() {
        assert!("blackhoel".parse::<Community>().is_err());
    }

    #[test]
    fn community_with_oversized_asn_is_rejected_pointing_at_large_form() {
        let e = "4200000000:666".parse::<Community>().unwrap_err();
        assert!(e.contains("16-bit ASN"), "{e}");
    }

    // -- tier rules ----------------------------------------------------------

    #[test]
    fn tier_rule_parses_conjunction() {
        let cfg = parse_ok(&MINIMAL.replace(
            "  node-id test1",
            "  node-id test1\n  tier-rule rtbh when action discard and age-at-least 45s",
        ));
        let r = &cfg.tier_rules[0];
        assert_eq!(r.tier, Some(Tier::Rtbh));
        assert_eq!(
            r.facts,
            vec![
                Fact::Action("discard".into()),
                Fact::AgeAtLeast(Duration::from_secs(45))
            ]
        );
    }

    #[test]
    fn tier_rule_none_is_an_explicit_refusal() {
        let cfg = parse_ok(&MINIMAL.replace(
            "  node-id test1",
            "  node-id test1\n  tier-rule none when vector dns_amplification",
        ));
        assert_eq!(cfg.tier_rules[0].tier, None);
    }

    #[test]
    fn tier_rule_with_unknown_fact_is_rejected() {
        let err = parse_err(&MINIMAL.replace(
            "  node-id test1",
            "  node-id test1\n  tier-rule rtbh when phase-of-moon full",
        ));
        match err {
            ConfigError::Parse { ref message, .. } => {
                assert!(message.contains("unknown fact"), "{message}");
                assert!(
                    message.contains("bps-at-least"),
                    "should list the alternatives: {message}"
                );
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn tier_rule_missing_when_keyword_is_rejected() {
        let err = parse_err(&MINIMAL.replace(
            "  node-id test1",
            "  node-id test1\n  tier-rule rtbh action discard",
        ));
        match err {
            ConfigError::Parse { ref message, .. } => {
                assert!(message.contains("expected `when`"), "{message}");
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    // -- cross-section validation --------------------------------------------

    #[test]
    fn node_id_is_required() {
        let err = parse_err(&MINIMAL.replace("  node-id test1", ""));
        assert!(format!("{err}").contains("node-id"), "{err}");
    }

    /// The authority boundary is not optional. Without it filterframe would
    /// announce whatever it was told to.
    #[test]
    fn originate_prefix_is_required() {
        let err = parse_err(&MINIMAL.replace("  originate-prefix 198.51.100.0/24", ""));
        let s = format!("{err}");
        assert!(s.contains("originate-prefix"), "{s}");
        assert!(s.contains("authority boundary"), "{s}");
    }

    #[test]
    fn gobgp_mode_requires_an_endpoint() {
        let err = parse_err(&MINIMAL.replace("  mode embedded", "  mode gobgp"));
        assert!(format!("{err}").contains("grpc-endpoint"), "{err}");
    }

    #[test]
    fn a_scrubber_peer_may_not_serve_rtbh() {
        let err = parse_err(&MINIMAL.replace("  role transit", "  role scrubber"));
        let s = format!("{err}");
        assert!(s.contains("cannot serve tier"), "{s}");
    }

    /// A blackhole announced with no community is just a host route, forwarded
    /// normally — the mitigation silently does nothing.
    #[test]
    fn an_rtbh_peer_without_a_community_is_refused() {
        let err = parse_err(&MINIMAL.replace("  community blackhole\n", ""));
        let s = format!("{err}");
        assert!(s.contains("no `community`"), "{s}");
        assert!(s.contains("forwarded normally"), "{s}");
    }

    #[test]
    fn duplicate_peer_addresses_are_refused() {
        let cfg = format!(
            "{MINIMAL}\npeer t2\n  role transit\n  address 203.0.113.1\n  remote-as 64511\n  community blackhole\n  allow-tier rtbh\n"
        );
        let err = parse_err(&cfg);
        assert!(format!("{err}").contains("duplicate peer address"), "{err}");
    }

    #[test]
    fn a_rule_selecting_an_unservable_tier_is_refused() {
        let err = parse_err(&MINIMAL.replace(
            "  node-id test1",
            "  node-id test1\n  tier-rule divert when action discard",
        ));
        let s = format!("{err}");
        assert!(s.contains("no peer allows that tier"), "{s}");
    }

    #[test]
    fn an_unconditional_rule_shadowing_later_rules_is_refused() {
        let err = parse_err(&MINIMAL.replace(
            "  node-id test1",
            "  node-id test1\n  tier-rule rtbh\n  tier-rule none when action discard",
        ));
        let s = format!("{err}");
        assert!(s.contains("can never fire"), "{s}");
    }

    /// A directive this build parses but does not act on is refused, and says
    /// so. Accepting it silently is strictly worse than a typo: a typo is caught
    /// by `unknown_directive`, where an accepted inert directive leaves an
    /// operator believing a guard is in force.
    #[test]
    fn directives_this_version_does_not_honour_are_refused() {
        for (section_anchor, directive) in [
            ("  url https://policy.example.net", "failure-threshold 3"),
            ("  url https://policy.example.net", "policy-loss-grace 15m"),
            ("  node-id test1", "converge-deadline 2s"),
        ] {
            let err = parse_err(
                &MINIMAL.replace(section_anchor, &format!("{section_anchor}\n  {directive}")),
            );
            let s = format!("{err}");
            assert!(s.contains("not honoured"), "{directive}: {s}");
            assert!(s.contains("Remove it"), "{directive}: {s}");
        }
    }

    /// `hold` is what the daemon does. `drain` would withdraw protection because
    /// a policy engine was unreachable, which is the failure the whole design
    /// exists to prevent — so it is refused rather than accepted and ignored.
    #[test]
    fn on_policy_loss_drain_is_refused_and_hold_is_accepted() {
        let err = parse_err(&MINIMAL.replace(
            "  url https://policy.example.net",
            "  url https://policy.example.net\n  on-policy-loss drain",
        ));
        let s = format!("{err}");
        assert!(s.contains("only ever adds"), "{s}");
        assert!(
            s.contains("max-lifetime"),
            "should name the real ceiling: {s}"
        );

        let cfg = parse_ok(&MINIMAL.replace(
            "  url https://policy.example.net",
            "  url https://policy.example.net\n  on-policy-loss hold",
        ));
        assert_eq!(cfg.policy_source.on_policy_loss, PolicyLoss::Hold);
    }

    // -- reload semantics ----------------------------------------------------

    #[test]
    fn identical_configs_reload_cleanly() {
        let a = parse_ok(MINIMAL);
        let b = parse_ok(MINIMAL);
        assert!(a.restart_only_delta(&b).is_ok());
    }

    #[test]
    fn hot_reloadable_changes_are_permitted() {
        let a = parse_ok(MINIMAL);
        let b = parse_ok(&MINIMAL.replace("  node-id test1", "  node-id test1\n  log-level debug"));
        assert!(a.restart_only_delta(&b).is_ok(), "log-level must be hot");
    }

    /// Flipping to enforce live would announce an already-computed desired set
    /// in one step, with no settle time and nobody watching.
    #[test]
    fn switching_mode_on_reload_is_refused_with_the_reason() {
        let a = parse_ok(MINIMAL);
        let b = parse_ok(&MINIMAL.replace("  node-id test1", "  node-id test1\n  mode enforce"));
        let e = a.restart_only_delta(&b).unwrap_err();
        assert!(e.contains("mode"), "{e}");
        assert!(e.contains("one step"), "should say why: {e}");
    }

    #[test]
    fn changing_the_bgp_section_on_reload_is_refused() {
        let a = parse_ok(MINIMAL);
        let b = parse_ok(&MINIMAL.replace("  local-as 64512", "  local-as 64513"));
        assert!(a.restart_only_delta(&b).is_err());
    }

    /// A module edit that reported "OK reloaded" and did nothing was the worst
    /// of both worlds: `never-blackhole` is the fastest lever during a mistaken
    /// mitigation, and adding it live left the operator believing it was in
    /// force. Refused, and the refusal names the section to look at.
    #[test]
    fn editing_a_module_section_on_reload_is_refused() {
        let with_module = format!("{MINIMAL}\nmodule rtbh\n  max-active 64\n");
        let a = parse_ok(&with_module);
        let b = parse_ok(&with_module.replace(
            "  max-active 64",
            "  max-active 64\n  never-blackhole 198.51.100.1/32",
        ));
        let e = a.restart_only_delta(&b).unwrap_err();
        assert!(e.contains("module sections cannot change"), "{e}");
        assert!(e.contains("module rtbh"), "should name the section: {e}");
        assert!(e.contains("Restart instead"), "{e}");
    }

    #[test]
    fn adding_a_module_on_reload_is_refused() {
        let a = parse_ok(MINIMAL);
        let b = parse_ok(&format!("{MINIMAL}\nmodule rtbh\n  max-active 8\n"));
        let e = a.restart_only_delta(&b).unwrap_err();
        assert!(e.contains("added or removed"), "{e}");
    }

    /// An unchanged module section must not block a reload of the things that
    /// *are* hot — otherwise the refusal would swallow the whole feature.
    #[test]
    fn an_unchanged_module_section_does_not_block_a_hot_edit() {
        let with_module = format!("{MINIMAL}\nmodule rtbh\n  max-active 64\n");
        let a = parse_ok(&with_module);
        let b =
            parse_ok(&with_module.replace("  node-id test1", "  node-id test1\n  log-level debug"));
        assert!(a.restart_only_delta(&b).is_ok(), "log-level must stay hot");
    }

    #[test]
    fn adding_a_peer_on_reload_is_refused() {
        let a = parse_ok(MINIMAL);
        let b = parse_ok(&format!(
            "{MINIMAL}\npeer t2\n  role transit\n  address 203.0.113.2\n  remote-as 64511\n  community blackhole\n  allow-tier rtbh\n"
        ));
        let e = a.restart_only_delta(&b).unwrap_err();
        assert!(e.contains("peers cannot be added"), "{e}");
    }
}
