//! Atomic file replacement.
//!
//! Everything filterframe writes to its state directory — the divert journal,
//! the reconfigure acknowledgement marker, the metrics textfile, the status
//! snapshot — is read by something else while the daemon is running. A reader
//! must never observe a half-written file, so every write goes through
//! write-to-temp, fsync, rename, fsync-the-directory.
//!
//! The `fsync` on the directory is the part people leave out. Without it the
//! rename is durable only once the filesystem gets round to it, which on a node
//! that has just lost power is exactly when the journal mattered.
//!
//! Temp files are created with `create_new`, so two writers racing produce an
//! error rather than interleaved bytes, and the temp name carries the process
//! id so a crashed run leaves an obviously-orphaned file rather than one that
//! looks live.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Why an atomic write could not be completed.
///
/// One variant per stage, because the operator response differs: a `Symlink`
/// refusal means someone has put something in the state directory that should
/// not be there, where `Io` usually means the disk is full or the directory
/// does not exist.
#[derive(Debug, thiserror::Error)]
pub enum AtomicError {
    #[error("{path} has no parent directory")]
    NoParent { path: PathBuf },

    #[error("refusing to write through a symlink at {path}")]
    Symlink { path: PathBuf },

    #[error("writing {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

type Result<T> = std::result::Result<T, AtomicError>;

fn io(path: &Path) -> impl Fn(std::io::Error) -> AtomicError + '_ {
    move |source| AtomicError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Replace `path` with `contents`, atomically.
///
/// Refuses if `path` is a symlink. filterframe writes into a directory it owns,
/// and a symlink appearing there is either a mistake or an attempt to make a
/// root-owned daemon write somewhere it should not — neither is worth
/// following.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> Result<()> {
    let path = path.as_ref();
    let parent = path.parent().ok_or_else(|| AtomicError::NoParent {
        path: path.to_path_buf(),
    })?;

    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(AtomicError::Symlink {
            path: path.to_path_buf(),
        });
    }

    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("filterframe"),
        std::process::id()
    ));

    // create_new so two writers racing fail loudly instead of interleaving.
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(io(&tmp))?;

    let result = (|| {
        file.write_all(contents.as_ref()).map_err(io(&tmp))?;
        file.sync_all().map_err(io(&tmp))
    })();
    drop(file);

    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(AtomicError::Io {
            path: path.to_path_buf(),
            source: e,
        });
    }

    // Durability of the rename itself. Skipped silently on platforms where
    // opening a directory for sync is not permitted — the rename has still
    // happened, it is only the ordering guarantee that is weaker.
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ff-atomic-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn writes_and_replaces() {
        let d = tempdir();
        let f = d.join("state.json");

        write(&f, b"first").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "first");

        write(&f, b"second").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "second");

        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn leaves_no_temp_files_behind() {
        let d = tempdir();
        write(d.join("a"), b"x").unwrap();
        let leftovers: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refuses_to_follow_a_symlink() {
        let d = tempdir();
        let target = d.join("elsewhere");
        let link = d.join("state.json");
        fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write(&link, b"hijacked").unwrap_err();
        assert!(matches!(err, AtomicError::Symlink { .. }), "{err:?}");
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "original",
            "the symlink target must be untouched"
        );

        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_directory_is_an_io_error_naming_the_path() {
        let d = tempdir();
        let err = write(d.join("nope").join("f"), b"x").unwrap_err();
        assert!(matches!(err, AtomicError::Io { .. }), "{err:?}");
        fs::remove_dir_all(&d).unwrap();
    }
}
