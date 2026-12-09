//! One command at a time changes the machine.

use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::names::{LOCK_FILE, RUNTIME_ROOT, TOOL};
use crate::system::Sys;

/// Held while a command changes the machine; released when dropped.
#[derive(Debug)]
pub(crate) struct Lock {
    _file: File,
}

/// Takes the lock, waiting up to two minutes for another run to finish.
pub(crate) fn take(sys: &Sys) -> Result<Lock> {
    sys.create_dir(RUNTIME_ROOT, 0o755)?;
    let path = sys.path(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| Error::io("open", Path::new(LOCK_FILE), &e))?;
    let mut said = false;
    let start = sys.clock.now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Lock { _file: file }),
            Err(TryLockError::WouldBlock) => {
                if !said {
                    eprintln!("{TOOL}: waiting for another {TOOL} command to finish…");
                    said = true;
                }
                if sys.clock.now().saturating_sub(start) > Duration::from_secs(120) {
                    return Err(Error::new(format!(
                        "another {TOOL} command has held {LOCK_FILE} for two minutes"
                    ))
                    .fix(format!("See what runs: pgrep -a {TOOL}")));
                }
                sys.clock.sleep(Duration::from_millis(250));
            }
            Err(TryLockError::Error(e)) => return Err(Error::io("lock", Path::new(LOCK_FILE), &e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake;

    #[test]
    fn a_second_lock_waits_then_gives_up() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        let held = take(&sys).unwrap();
        let e = take(&sys).unwrap_err().to_string();
        assert!(e.contains("two minutes"), "{e}");
        drop(held);
        assert!(take(&sys).is_ok());
    }
}
