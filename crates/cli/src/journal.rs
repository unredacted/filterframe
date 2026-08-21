//! Durable intent, and only that.
//!
//! Almost nothing needs persisting. Desired state is recomputed from the policy
//! engine every tick, and what is actually announced is read back from the
//! speaker — both are re-derivable, so writing them down would only create an
//! opportunity for the file and the world to disagree.
//!
//! One thing is not re-derivable, and it is why this file exists: **which
//! direction a sequence was moving when the process died.** A prefix announced
//! to both the scrubber and transit is simultaneously "engaging, step one done"
//! and "tearing down, step one done". Those want opposite continuations, and no
//! amount of reading the RIB distinguishes them.
//!
//! Each module owns its own format; this file only carries opaque blobs keyed
//! by module name, so adding a module never means changing the journal.
//!
//! It is **advisory about intent, never authoritative about the network.** A
//! journal saying "diverted" when the speaker disagrees does not make it so;
//! recovery resolves toward reachability and lets the reconciler re-assert.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::atomic;

pub const JOURNAL: &str = "journal.json";

/// Bumped only for a change an older daemon could misread. A journal it cannot
/// understand is discarded rather than guessed at.
const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Document {
    version: u32,
    /// Module name to that module's own serialised state.
    modules: BTreeMap<String, String>,
}

pub fn path(state_dir: impl AsRef<Path>) -> PathBuf {
    state_dir.as_ref().join(JOURNAL)
}

/// Record what each module is in the middle of.
///
/// Written **after** the tick whose intent it records, once per tick and only
/// when that intent changed.
///
/// This used to claim the opposite — written before the actions it authorises,
/// so that a process killed between the two over-states progress rather than
/// under-stating it. The daemon has never done that: a tick decides and acts as
/// one step, and the journal is written when it returns. So a process killed
/// mid-tick leaves an entry that *under*-states progress, which is the direction
/// the old comment said was dangerous.
///
/// Rather than reorder the write, recovery was made indifferent to it.
/// `Machine::recover` now resolves a journaled `Diverted` to `Announcing`, so an
/// entry that over-states progress and one that under-states it both land on
/// "re-assert the scrubber, let transit come back, re-confirm before suppressing
/// it again". The ordering is no longer load-bearing, which is a better place for
/// a durability guarantee to be than in a comment about write order.
pub fn write(
    state_dir: impl AsRef<Path>,
    modules: BTreeMap<String, String>,
) -> Result<(), atomic::AtomicError> {
    let doc = Document {
        version: FORMAT_VERSION,
        modules,
    };
    let body = serde_json::to_vec_pretty(&doc).expect("the journal document always serialises");
    atomic::write(path(state_dir), body)
}

/// Read a journal, if there is a usable one.
///
/// Every failure yields an empty result and says why. A missing journal is the
/// normal first start; a corrupt one falls back to adopting whatever the
/// speaker holds, which is the same conservative path a first start takes.
/// Refusing to boot over an unreadable journal would turn a cosmetic problem
/// into an outage.
pub fn read(state_dir: impl AsRef<Path>) -> BTreeMap<String, String> {
    let p = path(&state_dir);

    let raw = match std::fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(e) => {
            tracing::warn!(path = %p.display(), error = %e, "cannot read the journal");
            return BTreeMap::new();
        }
    };

    let doc: Document = match serde_json::from_str(&raw) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(
                path = %p.display(),
                error = %e,
                "the journal is unreadable; recovering from what the speaker holds instead"
            );
            return BTreeMap::new();
        }
    };

    if doc.version != FORMAT_VERSION {
        tracing::warn!(
            found = doc.version,
            expected = FORMAT_VERSION,
            "the journal was written by a different version; ignoring it"
        );
        return BTreeMap::new();
    }

    doc.modules
}

// A `clear` helper lands with `drain`, the command that withdraws everything
// and takes a node out of service. It is not declared here first: a function
// nothing calls is a dead-code allow wearing a docstring.

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-journal-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn one(k: &str, v: &str) -> BTreeMap<String, String> {
        BTreeMap::from([(k.to_string(), v.to_string())])
    }

    #[test]
    fn a_journal_round_trips() {
        let d = tempdir("roundtrip");
        let m = one("scrub-divert", r#"[["198.51.100.0/24","diverted"]]"#);
        write(&d, m.clone()).unwrap();
        assert_eq!(read(&d), m);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The normal first start.
    #[test]
    fn a_missing_journal_is_empty_not_an_error() {
        let d = tempdir("missing");
        assert!(read(&d).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Refusing to boot over an unreadable journal would turn a cosmetic
    /// problem into an outage.
    #[test]
    fn a_corrupt_journal_does_not_stop_recovery() {
        let d = tempdir("corrupt");
        std::fs::write(path(&d), "{ this is not json").unwrap();
        assert!(read(&d).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_journal_from_another_format_version_is_ignored() {
        let d = tempdir("version");
        std::fs::write(path(&d), r#"{"version":99,"modules":{"x":"y"}}"#).unwrap();
        assert!(read(&d).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Written through the atomic path, so a reader never sees a half-written
    /// document and a symlink in the state directory is refused.
    #[test]
    fn writing_leaves_no_temporary_files() {
        let d = tempdir("atomic");
        write(&d, one("scrub-divert", "[]")).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
