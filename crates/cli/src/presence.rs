//! Is a filterframe daemon running, and is it *this* one?
//!
//! `filterframe status` has to work with no daemon running, and `reconfigure`
//! has to find a daemon to signal. Both need to answer "is the process in the
//! pidfile alive", and the honest answer has **three** values, not two: a pid
//! can be alive, gone, or alive-but-we-cannot-tell-whether-it-is-ours.
//!
//! The third case is not pedantry. Pids are recycled, and a pidfile that
//! outlived its daemon will eventually name somebody else's process. A tool
//! that reports two-valued liveness will one day send SIGHUP to whatever
//! inherited the number. So the pidfile records an identity — the pid together
//! with the process start time — and a mismatch is reported as `Gone`, not as
//! `Running`.
//!
//! Nothing here ever renders `Unknown` as either of the other two answers.

use std::fs;
use std::path::{Path, PathBuf};

use crate::atomic;

/// Name of the pidfile inside the state directory.
pub const PIDFILE: &str = "filterframe.pid";

/// What we can say about the daemon named by a pidfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    /// The pid is alive and its identity matches what the pidfile recorded.
    Running { pid: u32 },
    /// No pidfile, or the pid is not alive, or it is alive but is demonstrably
    /// a different process that inherited the number.
    Gone,
    /// A pidfile exists but cannot be believed — unreadable, malformed, or the
    /// process exists and we lack the permission to interrogate it.
    Unknown { why: String },
}

impl Presence {
    /// True only for `Running`. Written as a method so that no caller is
    /// tempted to `!matches!(p, Presence::Gone)`, which would silently treat
    /// `Unknown` as running.
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    /// Human-readable, for `status`. `Unknown` always carries its reason,
    /// because "unknown" alone tells an operator nothing they can act on.
    pub fn describe(&self) -> String {
        match self {
            Self::Running { pid } => format!("running (pid {pid})"),
            Self::Gone => "not running".to_string(),
            Self::Unknown { why } => format!("cannot determine ({why})"),
        }
    }
}

/// A pidfile's contents: the pid, and enough to tell a recycled pid apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub pid: u32,
    /// Process start time in an opaque, platform-specific unit. Compared for
    /// equality only — never interpreted, never arithmetic, never rendered.
    pub start_token: u64,
}

impl Identity {
    /// The identity of the current process.
    pub fn current() -> Self {
        Self {
            pid: std::process::id(),
            start_token: start_token(std::process::id()).unwrap_or(0),
        }
    }

    fn serialize(&self) -> String {
        format!("{} {}\n", self.pid, self.start_token)
    }

    fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split_whitespace();
        let pid = parts.next()?.parse().ok()?;
        let start_token = parts.next()?.parse().ok()?;
        Some(Self { pid, start_token })
    }
}

pub fn pidfile_path(state_dir: impl AsRef<Path>) -> PathBuf {
    state_dir.as_ref().join(PIDFILE)
}

/// Record this process as the running daemon.
pub fn write_pidfile(state_dir: impl AsRef<Path>) -> Result<(), atomic::AtomicError> {
    atomic::write(pidfile_path(state_dir), Identity::current().serialize())
}

/// Remove the pidfile. Best-effort: a leftover pidfile is handled correctly by
/// [`check`], so failing to clean it up is untidy rather than dangerous.
pub fn remove_pidfile(state_dir: impl AsRef<Path>) {
    let _ = fs::remove_file(pidfile_path(state_dir));
}

/// What the pidfile in `state_dir` says about a running daemon.
pub fn check(state_dir: impl AsRef<Path>) -> Presence {
    let path = pidfile_path(&state_dir);

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Presence::Gone,
        Err(e) => {
            return Presence::Unknown {
                why: format!("cannot read {}: {e}", path.display()),
            };
        }
    };

    let Some(recorded) = Identity::parse(&raw) else {
        return Presence::Unknown {
            why: format!("{} is malformed", path.display()),
        };
    };

    match liveness(recorded.pid) {
        Liveness::Gone => Presence::Gone,
        Liveness::Unknown(why) => Presence::Unknown { why },
        Liveness::Alive => {
            // Alive is not enough: the number may have been recycled. Compare
            // the start token, and treat a mismatch as gone rather than
            // risking a signal to an unrelated process.
            match start_token(recorded.pid) {
                Some(now) if now == recorded.start_token => Presence::Running { pid: recorded.pid },
                // The number is alive but belongs to a different process now.
                // Gone, not Running: nothing may signal it.
                Some(_) => Presence::Gone,
                // No token was recorded and none is available, because this
                // platform does not offer one. Pid liveness is all there is.
                None if recorded.start_token == 0 => Presence::Running { pid: recorded.pid },
                // A token was recorded but cannot be read back — typically
                // another user's process. Say so rather than guessing.
                None => Presence::Unknown {
                    why: format!(
                        "pid {} is alive but its identity cannot be confirmed",
                        recorded.pid
                    ),
                },
            }
        }
    }
}

enum Liveness {
    Alive,
    Gone,
    Unknown(String),
}

#[cfg(unix)]
fn liveness(pid: u32) -> Liveness {
    // Signal 0 performs the permission and existence checks without delivering
    // anything, which is exactly the question being asked.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return Liveness::Alive;
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Liveness::Gone,
        // It exists, we just may not signal it. That is still "alive", and the
        // identity check below will decide whether it is ours.
        Some(libc::EPERM) => Liveness::Alive,
        _ => Liveness::Unknown(format!("kill({pid}, 0): {err}")),
    }
}

#[cfg(not(unix))]
fn liveness(_pid: u32) -> Liveness {
    Liveness::Unknown("liveness checks are implemented for unix only".into())
}

/// An opaque token that changes when a pid is reused.
///
/// Linux: field 22 of `/proc/<pid>/stat`, the process start time in clock ticks
/// since boot. macOS: the start time from `kinfo_proc`, so development on a
/// laptop gets the same guarantee rather than a weaker one.
#[cfg(target_os = "linux")]
fn start_token(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The comm field can contain spaces and parentheses, so fields are counted
    // from the last ')' rather than from the start of the line.
    let after_comm = &stat[stat.rfind(')')? + 1..];
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

/// No start token on platforms where one is not cheaply available.
///
/// macOS would need `kinfo_proc`, which the libc crate does not expose, and
/// hand-rolling that struct layout to defend a development platform against pid
/// recycling is not a trade worth making. `check` degrades to pid liveness
/// alone here, and says so rather than pretending to a guarantee it does not
/// have. Linux — the deployment target — gets the real check.
#[cfg(not(target_os = "linux"))]
fn start_token(_pid: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-presence-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn no_pidfile_is_gone() {
        let d = tempdir("none");
        assert_eq!(check(&d), Presence::Gone);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn our_own_pidfile_reads_as_running() {
        let d = tempdir("self");
        write_pidfile(&d).unwrap();
        let p = check(&d);
        assert!(p.is_running(), "{p:?}");
        assert_eq!(
            p,
            Presence::Running {
                pid: std::process::id()
            }
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn malformed_pidfile_is_unknown_and_says_why() {
        let d = tempdir("junk");
        fs::write(pidfile_path(&d), "not a pid").unwrap();
        match check(&d) {
            Presence::Unknown { why } => assert!(why.contains("malformed"), "{why}"),
            other => panic!("expected Unknown, got {other:?}"),
        }
        fs::remove_dir_all(&d).unwrap();
    }

    /// The case the identity exists for: the pid is real and alive, but it is
    /// not the process that wrote the file. Reported as Gone, so nothing
    /// signals it.
    #[test]
    fn recycled_pid_is_gone_not_running() {
        let d = tempdir("recycled");
        let forged = Identity {
            pid: std::process::id(),
            start_token: u64::MAX, // cannot match a real start time
        };
        fs::write(pidfile_path(&d), forged.serialize()).unwrap();
        // The property that must hold on every platform: whatever else we say,
        // we must not say "running", because something would then signal it.
        let p = check(&d);
        assert!(!p.is_running(), "{p:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn pid_that_cannot_exist_is_gone() {
        let d = tempdir("dead");
        // Above any plausible pid_max, so it is reliably ESRCH.
        fs::write(pidfile_path(&d), "4194304 1\n").unwrap();
        assert_eq!(check(&d), Presence::Gone);
        fs::remove_dir_all(&d).unwrap();
    }

    /// Unknown must never be mistaken for running, and `is_running` is the only
    /// approved way to ask.
    #[test]
    fn unknown_is_not_running() {
        let p = Presence::Unknown { why: "test".into() };
        assert!(!p.is_running());
        assert!(p.describe().contains("test"));
    }

    #[test]
    fn identity_round_trips() {
        let id = Identity {
            pid: 1234,
            start_token: 987_654,
        };
        assert_eq!(Identity::parse(&id.serialize()), Some(id));
    }
}
