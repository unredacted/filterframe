//! Shared vocabulary for filterframe.
//!
//! Everything in this crate is either a type both mitigation tiers need to
//! agree on, or a trait whose implementations live elsewhere. It deliberately
//! carries no async runtime, no HTTP client, and no BGP implementation, so
//! that a tier module can depend on it without inheriting the dependency
//! weight of the backends it never touches.
//!
//! The rule this enforces, borrowed from packetframe: tier modules depend only
//! on this crate and never on each other, and the CLI is the only crate that
//! knows all of them.

pub mod bgp;
pub mod config;
pub mod mitigation;
pub mod module;
pub mod plan;

pub use config::{Config, ConfigError};
pub use mitigation::{Mitigation, MitigationView, StaleReason};
pub use plan::Plan;

/// Version of the workspace, for `--version` and the `build_info` metric.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
