//! Logging setup, and the one thing about it that is load-bearing.
//!
//! `init()` is the first statement in `main`, before argument parsing, because
//! a configuration that fails to parse is itself something worth logging and
//! there is no earlier moment to be ready for it. It installs a filter that can
//! be swapped later, so the level from the config file can be applied once the
//! config has been read, and again on every reload, without tearing the
//! subscriber down.
//!
//! **Precedence is env-beats-file, decided once, and said out loud once.** If
//! `RUST_LOG` is set it wins for the life of the process and the daemon says so
//! at startup rather than silently ignoring a `log-level` line an operator is
//! staring at. A set-but-unparseable `RUST_LOG` warns and hands control back to
//! the file, because refusing to start over a malformed environment variable
//! helps nobody.

use std::sync::OnceLock;

use filterframe_common::config::LogLevel;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;

/// Upstream targets whose default verbosity is not useful here.
///
/// Each entry names the crate and the reason. They are demoted in every filter
/// the daemon builds, so raising the global level to `debug` during an incident
/// does not bury filterframe's own lines under someone else's.
///
/// To get one back: `RUST_LOG=filterframe=debug,<target>=debug`.
const NOISY_TARGETS: &[(&str, &str)] = &[
    // hyper logs every connection open and close at debug. The policy-source
    // client opens one every tick, so at a 2s tick this is 43k lines a day of
    // "connection established" surrounding the six lines that matter.
    ("hyper", "warn"),
    ("hyper_util", "warn"),
    // h2 traces frame-level flow control at debug, which is only ever useful
    // when debugging h2 itself.
    ("h2", "warn"),
    // rustls logs the full handshake at debug on every reconnect.
    ("rustls", "warn"),
    ("tower", "warn"),
];

/// Whether the file-configured level has any effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterSource {
    /// `RUST_LOG` was set and parsed. The config file's `log-level` is inert
    /// for the life of the process.
    Environment,
    /// The config file is in control.
    ConfigFile,
}

struct LogControl {
    handle: reload::Handle<EnvFilter, tracing_subscriber::Registry>,
    source: FilterSource,
}

static CONTROL: OnceLock<LogControl> = OnceLock::new();

/// Install the subscriber. Call once, first thing in `main`.
///
/// Returns whether the environment or the config file will control the level,
/// so the caller can report it rather than leaving an operator to guess why
/// their `log-level` line does nothing.
pub fn init() -> FilterSource {
    let (filter, source) = match std::env::var("RUST_LOG") {
        Ok(spec) if !spec.trim().is_empty() => match EnvFilter::try_new(&spec) {
            Ok(f) => (f, FilterSource::Environment),
            Err(e) => {
                // Deliberately not fatal. A malformed RUST_LOG is a mistake in
                // a unit file or a shell, and refusing to start over it turns a
                // typo into an outage.
                eprintln!(
                    "filterframe: RUST_LOG=\"{spec}\" could not be parsed ({e}); \
                     falling back to the configured log level"
                );
                (base_filter(LogLevel::Info), FilterSource::ConfigFile)
            }
        },
        _ => (base_filter(LogLevel::Info), FilterSource::ConfigFile),
    };

    let (layer, handle) = reload::Layer::new(filter);

    tracing_subscriber::registry()
        .with(layer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(false)
                .compact(),
        )
        .init();

    let _ = CONTROL.set(LogControl { handle, source });
    source
}

/// Apply the level from the configuration.
///
/// A no-op when `RUST_LOG` is in control — the caller does not need to check
/// first, and the asymmetry is deliberate: whoever set the environment variable
/// is debugging something and should not have it undone by a reload.
pub fn apply_config_level(level: LogLevel) {
    let Some(control) = CONTROL.get() else {
        // init() was never called. Only reachable in tests that use tracing
        // without a subscriber, where doing nothing is right.
        return;
    };
    if control.source == FilterSource::Environment {
        return;
    }
    if let Err(e) = control.handle.reload(base_filter(level)) {
        // The subscriber is gone, which means the process is on its way down.
        eprintln!("filterframe: could not apply log level {level:?}: {e}");
    }
}

/// Build a filter for `level`, with the noisy upstream targets demoted.
fn base_filter(level: LogLevel) -> EnvFilter {
    let mut spec = String::from(level.as_str());
    for (target, cap) in NOISY_TARGETS {
        spec.push(',');
        spec.push_str(target);
        spec.push('=');
        spec.push_str(cap);
    }
    // The spec is built from a closed set of constants, so a parse failure here
    // is a bug in this function rather than anything an operator did.
    EnvFilter::try_new(&spec).expect("filter spec is built from constants")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_level_produces_a_valid_filter() {
        for level in [
            LogLevel::Trace,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warn,
            LogLevel::Error,
        ] {
            let f = base_filter(level);
            assert!(f.to_string().contains(level.as_str()));
        }
    }

    /// The whole point of the demotion list: raising filterframe to debug must
    /// not raise hyper with it.
    #[test]
    fn noisy_targets_are_demoted_at_every_level() {
        let f = base_filter(LogLevel::Debug).to_string();
        for (target, cap) in NOISY_TARGETS {
            assert!(
                f.contains(&format!("{target}={cap}")),
                "{target} not demoted in {f}"
            );
        }
    }

    #[test]
    fn apply_before_init_is_a_no_op_rather_than_a_panic() {
        // CONTROL is unset in this test binary unless another test raced to
        // init, and either way this must not panic.
        apply_config_level(LogLevel::Debug);
    }
}
