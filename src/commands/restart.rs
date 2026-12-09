//! `restart`, and `restart --stale` for the upgrade watcher.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use crate::cli::RestartArgs;
use crate::error::Result;
use crate::lock;
use crate::names::TOOL;
use crate::netbird;
use crate::registry::{self, Network};
use crate::system::Sys;
use crate::systemd;

use super::{Out, wait_answering};

/// `multibird restart`.
pub(crate) fn run(sys: &Sys, a: &RestartArgs, out: &mut Out<'_>) -> Result<u8> {
    let what = if a.stale {
        "restart --stale".to_owned()
    } else if a.all {
        "restart --all".to_owned()
    } else {
        format!("restart {}", a.name.as_deref().unwrap_or(""))
    };
    sys.require_root(&what)?;
    let nets = match &a.name {
        Some(n) => vec![registry::get(sys, n)?],
        None => registry::list(sys)?,
    };
    // Not in the middle of another command's down-and-up.
    let _lock = lock::take(sys)?;
    if a.stale {
        return stale(sys, &nets, out);
    }
    for net in &nets {
        // try-restart: a network stopped with 'down --stop' stays stopped.
        if !systemd::state(sys, &net.unit).is_ok_and(|s| s.running()) {
            out.note(format_args!(
                "{} isn't running, so it stays stopped (start it: sudo {TOOL} up {})",
                net.unit, net.name
            ));
            continue;
        }
        systemd::ctl(sys, &["try-restart"], &[&net.unit])?;
        wait_answering(sys, net)?;
        out.ok(format_args!("restarted {}", net.unit));
    }
    Ok(0)
}

/// A file's identity and content stamp: device, inode, size, modification time.
fn stamp(path: &Path) -> Option<(u64, u64, u64, i64, i64)> {
    let m = fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

/// Waits until a binary has stopped changing (a package manager may still be writing it)
/// and runs.
fn wait_stable(sys: &Sys, bin: &str) -> bool {
    // The first look only records the stamp: "settled" means unchanged across one step.
    let mut last = None;
    sys.wait_until(Duration::from_secs(120), Duration::from_secs(2), || {
        let now = stamp(Path::new(bin));
        let settled = now.is_some() && last.as_ref() == Some(&now);
        last = Some(now);
        settled && netbird::version(sys, bin).is_ok()
    })
}

/// Whether the process runs a binary that has since been replaced.
fn runs_replaced_binary(sys: &Sys, pid: u32, bin: &str) -> bool {
    let exe = format!("/proc/{pid}/exe");
    if sys
        .read_link(&exe)
        .is_some_and(|t| t.ends_with(" (deleted)"))
    {
        return true;
    }
    match (stamp(&sys.path(&exe)), stamp(Path::new(bin))) {
        (Some(a), Some(b)) => (a.0, a.1) != (b.0, b.1),
        _ => false,
    }
}

#[allow(clippy::unnecessary_wraps)] // the command's result
fn stale(sys: &Sys, nets: &[Network], out: &mut Out<'_>) -> Result<u8> {
    let bins: BTreeSet<&str> = nets.iter().map(|n| n.netbird.as_str()).collect();
    let mut ready = BTreeSet::new();
    for bin in bins {
        if let Err(why) = sys.trusted_file(bin) {
            out.warn(format_args!(
                "{why}; root won't run it, so its daemons keep running as they are"
            ));
            continue;
        }
        if wait_stable(sys, bin) {
            ready.insert(bin);
        } else {
            out.warn(format_args!(
                "{bin} is missing or still changing; its daemons keep running as they are"
            ));
        }
    }
    let mut restarted = 0;
    let mut failed = false;
    for net in nets {
        if !ready.contains(net.netbird.as_str()) {
            continue;
        }
        let Ok(st) = systemd::state(sys, &net.unit) else {
            continue;
        };
        if !st.running() || st.main_pid == 0 {
            continue;
        }
        if !runs_replaced_binary(sys, st.main_pid, &net.netbird) {
            out.ok(format_args!(
                "{} already runs the current {}",
                net.unit, net.netbird
            ));
            continue;
        }
        if let Err(e) = systemd::ctl(sys, &["try-restart"], &[&net.unit]) {
            out.warn(e.what());
            failed = true;
            continue;
        }
        restarted += 1;
        match wait_answering(sys, net) {
            Ok(_) => out.ok(format_args!(
                "restarted {} on the new {}",
                net.unit, net.netbird
            )),
            Err(e) => {
                out.warn(e.what());
                failed = true;
            }
        }
    }
    if restarted == 0 && !failed {
        out.line("No daemon runs a replaced binary; nothing to restart.");
    }
    Ok(u8::from(failed))
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    #[test]
    fn only_daemons_on_a_replaced_binary_restart() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://a.example.com"])
                .0,
            0
        );
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://b.example.com"])
                .0,
            0
        );
        m.clear_calls();
        let (code, text) = m.run_root(&["restart", "--stale"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("nothing to restart"), "{text}");
        // An upgrade: a new file is renamed over the old one.
        m.replace_netbird();
        let (code, text) = m.run_root(&["restart", "--stale"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("restarted multibird-work.service"), "{text}");
        assert!(text.contains("restarted multibird-lab.service"), "{text}");
        // Done once, a second trigger finds nothing.
        let (_, text) = m.run_root(&["restart", "--stale"]);
        assert!(text.contains("nothing to restart"), "{text}");
    }

    #[test]
    fn a_deleted_binary_counts_as_replaced() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://a.example.com"])
                .0,
            0
        );
        m.mark_exe_deleted("multibird-work.service");
        let (_, text) = m.run_root(&["restart", "--stale"]);
        assert!(text.contains("restarted multibird-work.service"), "{text}");
    }

    #[test]
    fn restart_one() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://a.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_root(&["restart", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            m.calls()
                .iter()
                .any(|c| c == "systemctl try-restart -- multibird-work.service")
        );
        // A network stopped on purpose stays stopped.
        assert_eq!(m.run_root(&["down", "work", "--stop"]).0, 0);
        let (code, text) = m.run_root(&["restart", "--all"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("stays stopped"), "{text}");
        assert!(!m.unit_active("multibird-work.service"));
        let (code, text) = m.run_root(&["repair"]);
        assert_eq!(code, 0, "{text}");
        assert!(!m.unit_active("multibird-work.service"), "{text}");
    }
}
