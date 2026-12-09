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
    // Declared first, so the file closes before the guard below goes.
    _file: File,
    #[cfg(test)]
    _no_spawns: std::sync::RwLockReadGuard<'static, ()>,
}

/// In the tests, real processes start only while no test has a lock file open (see
/// [`spawning_alone`]). A new process holds a copy of every open file until it runs its
/// program, so a lock another test drops meanwhile stays held a moment longer, and with
/// the tests' clock, which doesn't really sleep, the next command gives up waiting at once.
#[cfg(test)]
static SPAWNS: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Runs `f`, which starts real processes, while no test has a lock file open.
#[cfg(test)]
pub(crate) fn spawning_alone<T>(f: impl FnOnce() -> T) -> T {
    use std::sync::TryLockError as Busy;
    loop {
        // `try_write`, never `write`: a waiting writer could keep readers out for good.
        let guard = match SPAWNS.try_write() {
            Ok(guard) => guard,
            Err(Busy::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(Busy::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
        };
        let out = f();
        drop(guard);
        return out;
    }
}

/// Takes the lock, waiting up to two minutes for another run to finish.
pub(crate) fn take(sys: &Sys) -> Result<Lock> {
    #[cfg(test)]
    let no_spawns = SPAWNS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            Ok(()) => {
                return Ok(Lock {
                    _file: file,
                    #[cfg(test)]
                    _no_spawns: no_spawns,
                });
            }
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
        drop(take(&sys).unwrap());
        // Another command holds the lock, on a thread of its own (one thread holds one).
        let path = sys.path(LOCK_FILE);
        let (held, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let other = std::thread::spawn(move || {
            let _no_spawns = SPAWNS.read().unwrap();
            let file = File::options().write(true).open(path).unwrap();
            file.try_lock().unwrap();
            held.0.send(()).unwrap();
            release.1.recv().unwrap();
        });
        held.1.recv().unwrap();
        let e = take(&sys).unwrap_err().to_string();
        assert!(e.contains("two minutes"), "{e}");
        release.0.send(()).unwrap();
        other.join().unwrap();
        assert!(take(&sys).is_ok());
    }

    #[test]
    fn no_process_starts_while_a_lock_file_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        let lock = take(&sys).unwrap();
        let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&started);
        let spawner = std::thread::spawn(move || {
            spawning_alone(|| flag.store(true, std::sync::atomic::Ordering::SeqCst));
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
        drop(lock);
        spawner.join().unwrap();
        assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    }
}
