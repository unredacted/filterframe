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

use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Success.
///
/// The rest of the exit-code contract lands with the code that returns it:
/// 1 for a startup refusal (config, validation, engage), 2 for a post-engage
/// runtime failure, 3 for `plan --exit-on-drift` finding a delta. Declaring
/// them before anything can return them would only be a dead-code allow.
const EXIT_OK: u8 = 0;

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
    /// Print the resolved version and build identity.
    ///
    /// Exists as a subcommand as well as a flag so that a package's install
    /// verification has one command that exercises argument parsing and exits
    /// zero without needing a configuration file to be present.
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Version => {
            println!("filterframe {}", filterframe_common::VERSION);
            ExitCode::from(EXIT_OK)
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
}
