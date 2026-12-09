//! State kept under the repository's common git dir
//! (`<git-common-dir>/gitgo-merge/`): holds, resolve jobs, the train lock.
//! Files are replaced atomically (write, fsync, rename) and changed under a
//! file lock, so two processes never interleave a read-modify-write.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Error, Repo};

pub(crate) fn state_dir(repo: &Repo) -> Result<PathBuf, Error> {
    let dir = repo.common_dir().join("gitgo-merge");
    fs::create_dir_all(&dir).map_err(|e| {
        std::io::Error::new(e.kind(), format!("cannot create {}: {e}", dir.display()))
    })?;
    Ok(dir)
}

/// Writes `bytes` to `path` so a reader sees the old file or the new one,
/// never half of it.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    static N: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

/// An exclusive advisory lock (`flock`) on a file. The system drops it when
/// the process exits, however it exits, so a crash never leaves it stuck and
/// a reused pid never keeps it. The file itself stays: removing it would let
/// a waiter lock the unlinked file while a newcomer locks a fresh one.
#[derive(Debug)]
pub(crate) struct Lock {
    _file: File,
}

impl Lock {
    /// Takes the lock, waiting up to `wait`.
    pub(crate) fn acquire(path: &Path, wait: Duration) -> Result<Self, Error> {
        let deadline = Instant::now() + wait;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(Error::Conflict(format!(
                            "{} is held by another gitgo-merge process",
                            path.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }
}

/// A file-system-safe name for a branch: `/` and anything unusual become `-`,
/// with a hash suffix so two names never share a directory.
pub(crate) fn slug(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    s.truncate(80);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{}-{:08x}", s.trim_start_matches('.'), h & 0xffff_ffff)
}
