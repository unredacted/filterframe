//! The filterframe binary.
//!
//! filterframe executes DDoS mitigations that a policy engine has already
//! decided on, as BGP announcements: a host route with a blackhole community
//! for the fast tier, and a scrubbing-provider diversion for the slow one. It
//! never detects an attack, never forwards a packet, and never configures an
//! interface.
//!
//! The invariant everything else derives from is that filterframe only ever
//! *adds* BGP objects. It never withdraws a route that is carrying traffic, so
//! its own death degrades toward normal routing rather than toward an outage.

mod atomic;
mod daemon;
mod journal;
mod logging;
mod metrics;
mod plan_cmd;
mod presence;
mod probe;
mod reconcile;
mod status;
mod tunnel;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use filterframe_common::Config;

/// Success.
const EXIT_OK: u8 = 0;
/// Refused before anything was announced: bad configuration, failed validation,
/// or a startup precondition that did not hold.
const EXIT_STARTUP_ERROR: u8 = 1;
/// The daemon was running and something failed afterwards.
const EXIT_RUNTIME_ERROR: u8 = 2;

/// Where the daemon looks when `--config` is not given.
///
/// Deliberately not the shipped `example.conf`: that file is a document, and an
/// operator who has not yet written a configuration should get "no such file"
/// rather than a daemon that starts with someone else's peers.
const DEFAULT_CONFIG: &str = "/etc/filterframe/filterframe.conf";

#[derive(Parser)]
#[command(
    name = "filterframe",
    version,
    about = "DDoS mitigation control plane.",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon in the foreground.
    ///
    /// filterframe does not fork. systemd is the supervisor, and a daemon that
    /// backgrounds itself only makes supervision harder. The process runs until
    /// SIGTERM or SIGINT, reloads on SIGHUP, and leaves its announcements in
    /// place when it exits — they are protecting something, and a restart must
    /// not un-blackhole a host mid-attack.
    Run {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },

    /// Parse and validate a configuration without starting anything.
    ///
    /// Checks the grammar and every cross-section rule — that peers can serve
    /// the tiers they are allowed, that the authority boundary covers what the
    /// modules want to announce, that no rule is shadowed by an earlier one.
    /// Touches no network and no router.
    Check {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },

    /// Reload a running daemon's configuration.
    ///
    /// Sends SIGHUP and waits for the daemon to say what happened, so this
    /// exits non-zero when an edit is refused rather than leaving you to read
    /// the journal. Equivalent to `systemctl reload filterframe`.
    ///
    /// Directives bound at startup — the BGP section, the peer list, the
    /// operating mode — are refused by name. The running configuration always
    /// stays in force.
    Reconfigure {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },

    /// Show what filterframe would do with a given set of mitigations.
    ///
    /// Prints the decision for every mitigation — which tier, which rule line
    /// decided it, and why anything was left unhandled — followed by the
    /// desired set of engagements. Announces nothing and contacts nothing.
    ///
    /// With `--from-file` it reads a recorded policy-engine response instead of
    /// polling, which makes it a genuine dry run of the daemon's reasoning that
    /// can be exercised offline, in review, and in CI.
    Plan {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// A recorded `GET /v1/mitigations` response body to reason about.
        #[arg(long, value_name = "PATH")]
        from_file: PathBuf,

        /// Emit JSON rather than the human-readable rendering.
        #[arg(long)]
        json: bool,
    },

    /// Show what filterframe is doing.
    ///
    /// Reads the snapshot the daemon publishes to its state directory, so it
    /// works with no daemon running — which is often exactly why you are
    /// running it. The daemon's presence is reported as the three-valued thing
    /// it is: running, not running, or cannot be determined, never guessed.
    Status {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// Emit the raw snapshot as JSON rather than the report.
        #[arg(long)]
        json: bool,
    },

    /// Explain what filterframe would decide for a hypothetical mitigation.
    ///
    /// Answers "why is this blackholed" and "why isn't it" without waiting for
    /// it to happen again. Prints which rule matched, on which line, and what
    /// the resulting engagement would be — or why there is none.
    Explain {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// The address under attack.
        victim: std::net::IpAddr,

        /// What the policy engine chose. Rules matching on `action` need this.
        #[arg(long, default_value = "discard")]
        action: String,

        /// The attack vector the detector reported.
        #[arg(long, default_value = "udp_flood")]
        vector: String,

        /// How long the mitigation has existed, e.g. `30s` or `5m`.
        #[arg(long, default_value = "60s", value_parser = parse_duration_arg)]
        age: std::time::Duration,

        /// Observed attack rate, e.g. `2gbps`. Omit to model having no sample,
        /// which is what a rate rule sees when the history endpoint is empty.
        #[arg(long, value_parser = parse_bps_arg)]
        bps: Option<u64>,
    },

    /// Print the return-path configuration for an operator to install.
    ///
    /// filterframe verifies the return path and refuses to divert when it is
    /// not usable. It does not create it: that needs CAP_NET_ADMIN, which is
    /// root over the whole dataplane, and the daemon ships with an empty
    /// capability set on purpose. This emits the systemd-networkd units with
    /// the MTU arithmetic and the two settings people get wrong already done.
    TunnelRender {
        /// Interface name, matching `return-tunnel` in the config.
        interface: String,

        /// Our end of the tunnel.
        #[arg(long)]
        local: String,

        /// The provider's end.
        #[arg(long)]
        remote: String,

        /// Provider-assigned GRE key, if they use one. Costs four bytes of MTU.
        #[arg(long)]
        key: Option<u32>,

        /// Address to put on the tunnel, e.g. the /30 the provider assigned.
        #[arg(long)]
        address: Option<String>,

        /// Render an IPv6 tunnel.
        #[arg(long)]
        ipv6: bool,
    },

    /// Print the resolved version.
    ///
    /// Exists as a subcommand as well as a flag so that a package's install
    /// verification has one command exercising argument parsing that exits zero
    /// with no configuration file present.
    Version,
}

impl Command {
    fn config_path(&self) -> PathBuf {
        let explicit = match self {
            Self::Run { config }
            | Self::Check { config }
            | Self::Reconfigure { config }
            | Self::Plan { config, .. }
            | Self::Status { config, .. }
            | Self::Explain { config, .. } => config.as_ref(),
            Self::Version | Self::TunnelRender { .. } => None,
        };
        explicit
            .cloned()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG))
    }
}

/// Accept the same duration spellings the config grammar does, so an operator
/// does not have to learn a second set for the CLI.
fn parse_duration_arg(s: &str) -> Result<std::time::Duration, String> {
    filterframe_common::config::parse_duration(s)
}

fn parse_bps_arg(s: &str) -> Result<u64, String> {
    filterframe_common::config::parse_bps(s)
}

/// Dry-run the rule table against one hypothetical mitigation.
fn explain(
    cfg: &Config,
    victim: std::net::IpAddr,
    action: &str,
    vector: &str,
    age: std::time::Duration,
    bps: Option<u64>,
) {
    use filterframe_common::mitigation::{ActionType, Mitigation, MitigationStatus};

    let m = Mitigation {
        id: "explain".into(),
        victim,
        status: MitigationStatus::Active,
        action: match action {
            "police" => ActionType::Police,
            "discard" => ActionType::Discard,
            other => ActionType::Other(other.to_string()),
        },
        vector: vector.to_string(),
        customer: None,
        pop: cfg.policy_source.pop.clone(),
        acknowledged: false,
        age,
        ttl_remaining: None,
        bps,
    };

    println!("Given a mitigation for {victim}:");
    println!("  action  {action}");
    println!("  vector  {vector}");
    println!("  age     {}s", age.as_secs());
    match bps {
        Some(v) => println!("  rate    {v} bps"),
        // Worth stating outright: it is the single most common reason a divert
        // rule does not fire, and it looks like nothing at all in the output.
        None => println!("  rate    no sample (rules matching on rate cannot fire)"),
    }
    println!();

    match filterframe_common::plan::classify(&cfg.tier_rules, &m) {
        Some(rule) => {
            println!(
                "Matched the rule on line {}: {}",
                rule.line,
                match rule.tier {
                    Some(t) => format!("tier {}", t.as_str()),
                    None => "explicitly refused (tier-rule none)".to_string(),
                }
            );
            for fact in &rule.facts {
                println!("  because {fact:?}");
            }
        }
        None => {
            println!("No rule matched. The mitigation would be reported as unhandled.");
            return;
        }
    }

    let plan = filterframe_common::plan::desired_state(cfg, std::slice::from_ref(&m));
    println!();
    if plan.engagements.is_empty() {
        println!("Resulting engagements: none.");
        for d in plan.unhandled() {
            if let Some(u) = &d.unhandled {
                println!("  not actionable here: {u:?}");
            }
        }
    } else {
        println!("Resulting engagements:");
        for e in &plan.engagements {
            println!("  {} {}", e.tier.as_str(), e.prefix);
        }
    }
}

fn main() -> ExitCode {
    // First statement, before argument parsing: a configuration that fails to
    // parse is itself worth logging, and there is no earlier moment to be ready.
    let filter_source = logging::init();

    let cli = Cli::parse();
    let path = cli.command.config_path();

    match cli.command {
        Command::TunnelRender {
            interface,
            local,
            remote,
            key,
            address,
            ipv6,
        } => {
            print!(
                "{}",
                tunnel::render(&tunnel::Request {
                    interface,
                    local,
                    remote,
                    key,
                    address,
                    ipv6,
                })
            );
            ExitCode::from(EXIT_OK)
        }

        Command::Version => {
            println!("filterframe {}", filterframe_common::VERSION);
            ExitCode::from(EXIT_OK)
        }

        Command::Plan {
            from_file, json, ..
        } => {
            let cfg = match Config::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
            };
            match plan_cmd::run(&cfg, &from_file, json) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(EXIT_STARTUP_ERROR)
                }
            }
        }

        Command::Status { json, .. } => {
            let cfg = match Config::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
            };
            let snap = status::read(&cfg.global.state_dir);
            if json {
                match &snap {
                    Some(s) => println!(
                        "{}",
                        serde_json::to_string_pretty(s).expect("the snapshot always serialises")
                    ),
                    None => println!("null"),
                }
            } else {
                print!("{}", status::render(&cfg.global.state_dir, snap.as_ref()));
            }
            ExitCode::from(EXIT_OK)
        }

        Command::Explain {
            victim,
            action,
            vector,
            age,
            bps,
            ..
        } => {
            let cfg = match Config::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
            };
            explain(&cfg, victim, &action, &vector, age, bps);
            ExitCode::from(EXIT_OK)
        }

        Command::Check { .. } => match Config::from_file(&path) {
            Ok(cfg) => {
                println!("{} is valid", path.display());
                println!("  node-id      {}", cfg.global.node_id);
                println!("  mode         {}", cfg.global.mode.as_str());
                println!("  bgp          {}", cfg.bgp.mode.as_str());
                println!("  peers        {}", cfg.peers.len());
                println!("  tier rules   {}", cfg.tier_rules.len());
                println!("  modules      {}", cfg.modules.len());
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(EXIT_STARTUP_ERROR)
            }
        },

        Command::Reconfigure { .. } => {
            let cfg = match Config::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    // Refuse before signalling: there is no point asking a
                    // healthy daemon to read a file we already know is broken.
                    eprintln!("{e}");
                    eprintln!("not signalling the daemon; its running configuration is unchanged");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
            };
            match daemon::reconfigure(&cfg.global.state_dir) {
                daemon::ReconfigureOutcome::Applied => {
                    println!("configuration reloaded");
                    ExitCode::from(EXIT_OK)
                }
                daemon::ReconfigureOutcome::Refused(why) => {
                    eprintln!("the daemon refused this configuration: {why}");
                    eprintln!("its running configuration is unchanged");
                    ExitCode::from(EXIT_STARTUP_ERROR)
                }
                daemon::ReconfigureOutcome::NotRunning => {
                    eprintln!(
                        "no filterframe is running with state directory {}",
                        cfg.global.state_dir.display()
                    );
                    ExitCode::from(EXIT_STARTUP_ERROR)
                }
                daemon::ReconfigureOutcome::TimedOut => {
                    eprintln!(
                        "the daemon did not acknowledge within {}s; it may be wedged",
                        daemon::RECONFIGURE_TIMEOUT.as_secs()
                    );
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            }
        }

        Command::Run { .. } => {
            let cfg = match Config::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
            };

            logging::apply_config_level(cfg.global.log_level);
            if filter_source == logging::FilterSource::Environment {
                // Said once, out loud: otherwise an operator edits `log-level`,
                // reloads, sees no change, and has no way to know why.
                tracing::info!(
                    "RUST_LOG is set and takes precedence; the configured log-level is inert \
                     for the life of this process"
                );
            }

            match daemon::run(cfg, path) {
                Ok(daemon::Termination::Requested) => {
                    tracing::info!("stopped");
                    ExitCode::from(EXIT_OK)
                }
                Err(e @ daemon::RunError::Startup(_)) => {
                    tracing::error!(error = %e, "refusing to start");
                    ExitCode::from(EXIT_STARTUP_ERROR)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// clap's derive macros can produce a definition that only fails at
    /// runtime — a duplicate short flag, say. This is clap's own assertion
    /// suite over the built command, and it is cheap enough to keep forever.
    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn version_is_not_empty() {
        assert!(!filterframe_common::VERSION.is_empty());
    }

    #[test]
    fn config_defaults_to_the_documented_path() {
        let c = Command::Run { config: None };
        assert_eq!(c.config_path(), PathBuf::from(DEFAULT_CONFIG));
    }

    #[test]
    fn explicit_config_wins() {
        let c = Command::Check {
            config: Some(PathBuf::from("/tmp/other.conf")),
        };
        assert_eq!(c.config_path(), PathBuf::from("/tmp/other.conf"));
    }

    /// The default must not be the shipped example: an operator who has written
    /// no configuration should get "no such file", not a daemon running with
    /// documentation-range peers.
    #[test]
    fn the_default_config_is_not_the_shipped_example() {
        assert!(!DEFAULT_CONFIG.contains("example"));
    }
}
