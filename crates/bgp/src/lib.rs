//! BGP speaker backends.
//!
//! A sibling crate rather than a module, because both mitigation tiers need a
//! speaker and the house rule is that tier modules depend only on `common` and
//! never on each other. The CLI constructs the backend and hands it down.
//!
//! The mock lives here alongside the real backends rather than behind
//! `#[cfg(test)]`, because it is not a test double: `mode observe` runs the
//! entire daemon against it in production, which is how filterframe is expected
//! to land on a node for the first time. It has to be as correct as the others.

#[cfg(feature = "gobgp")]
pub mod gobgp;
pub mod mock;

#[cfg(feature = "gobgp")]
pub use gobgp::GoBgpSpeaker;
pub use mock::MockSpeaker;
