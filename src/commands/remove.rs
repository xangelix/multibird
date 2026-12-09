//! `remove` and `uninstall`.

use std::time::Duration;

use crate::cli::RemoveArgs;
use crate::error::Result;
use crate::lock;
use crate::names::{self, TOOL};
use crate::netbird;
use crate::registry::{self, Network};
use crate::system::Sys;
use crate::systemd;
use crate::unit;

use super::{Out, remove_watcher, unit_path};

/// `multibird remove`.
pub(crate) fn remove(sys: &Sys, a: &RemoveArgs, out: &mut Out<'_>) -> Result<u8> {
    let net = registry::get(sys, &a.name)?;
    sys.require_root(&format!(
        "remove {}{}",
        a.name,
        if a.purge { " --purge" } else { "" }
    ))?;
    let _lock = lock::take(sys)?;
    remove_one(sys, &net, a.purge, out)?;
    if registry::list(sys)?.is_empty() {
        remove_watcher(sys)?;
        out.ok("no networks left: removed the upgrade watcher");
    }
    Ok(0)
}

fn remove_one(sys: &Sys, net: &Network, purge: bool, out: &mut Out<'_>) -> Result<()> {
    out.line(format_args!("Removing '{}'", net.name));
    if !net.is_managed() {
        registry::delete(sys, &net.name)?;
        out.ok(format_args!(
            "forgot '{}'; its daemon ({}) is untouched",
            net.name, net.unit
        ));
        return Ok(());
    }
    let running = systemd::state(sys, &net.unit).is_ok_and(|s| s.running());
    if purge && !running {
        out.warn(format_args!(
            "its daemon isn't running, so the peer can't be deregistered: delete it in the network's dashboard (Peers)"
        ));
    }
    if purge && running {
        // Deregistering frees the peer in its network's dashboard.
        match netbird::command(sys, net, &["deregister"]).and_then(|mut c| {
            c.timeout = Some(Duration::from_secs(30));
            sys.run(&c)
        }) {
            Ok(o) if o.success() => out.ok("deregistered the peer from its network"),
            Ok(o) => {
                out.warn(format_args!("couldn't deregister the peer ({}); delete it in the network's dashboard (Peers)", o.reason()));
            }
            Err(e) => out.warn(format_args!(
                "{}; delete the peer in the network's dashboard (Peers)",
                e.what()
            )),
        }
    }
    let file = unit_path(&net.unit);
    let ours = sys.read_opt(&file)?.is_some_and(|t| unit::is_ours(&t));
    if sys.exists(&file) && !ours {
        out.warn(format_args!(
            "{file} wasn't written by {TOOL}; left in place"
        ));
    } else {
        // Stopping takes the interface, the firewall table and the DNS settings down with it.
        let _ = systemd::ctl(sys, &["disable", "--now"], &[&net.unit]);
        sys.remove_file(&file)?;
        systemd::daemon_reload(sys)?;
        out.ok(format_args!("stopped the daemon and removed {file}"));
    }
    registry::delete(sys, &net.name)?;
    if purge {
        sys.remove_dir_all(&net.state_dir)?;
        sys.remove_dir_all(&names::root_cli_dir(&net.name))?;
        out.ok(format_args!(
            "deleted {} (this machine's identity on that network)",
            net.state_dir
        ));
        out.more(format_args!(
            "Each user's login hints for it stay in ~/.local/state/{TOOL}/{}; delete them if you like.",
            net.name
        ));
    } else {
        out.ok(format_args!(
            "kept {} (this machine's identity on that network)",
            net.state_dir
        ));
        out.more(format_args!(
            "'sudo {TOOL} add {} --url {}' brings it back; 'remove --purge' deletes it.",
            net.name,
            net.management_url.as_deref().unwrap_or("<url>")
        ));
    }
    Ok(())
}

/// `multibird uninstall`.
pub(crate) fn uninstall(sys: &Sys, purge: bool, out: &mut Out<'_>) -> Result<u8> {
    sys.require_root(&format!("uninstall{}", if purge { " --purge" } else { "" }))?;
    let _lock = lock::take(sys)?;
    for net in registry::list(sys)? {
        remove_one(sys, &net, purge, out)?;
    }
    remove_watcher(sys)?;
    sys.remove_dir_all(&format!("/etc/{TOOL}"))?;
    if purge {
        sys.remove_dir_all(names::STATE_ROOT)?;
    }
    out.ok(format_args!("removed {TOOL}'s units and /etc/{TOOL}"));
    out.more(format_args!(
        "Remove the program itself the way it was installed (cargo uninstall {TOOL}, or delete {}).",
        sys.exe
    ));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    #[test]
    fn remove_keeps_the_identity_unless_purged() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://lab.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_root(&["remove", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(!m.exists("/etc/systemd/system/multibird-work.service"));
        assert!(!m.exists("/etc/multibird/networks/work.json"));
        assert!(m.exists("/var/lib/multibird/work/default.json"));
        assert!(
            m.exists("/etc/systemd/system/multibird-netbird-upgrade.path"),
            "lab still needs it"
        );
        assert_eq!(m.netbird_calls("deregister"), 0);
        let (code, text) = m.run_root(&["remove", "lab", "--purge"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("deregistered"), "{text}");
        assert!(!m.exists("/var/lib/multibird/lab"));
        assert!(
            !m.exists("/etc/systemd/system/multibird-netbird-upgrade.path"),
            "no networks left"
        );
    }

    #[test]
    fn purging_a_stopped_network_says_the_peer_stays() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.stop_unit("multibird-work.service");
        let (code, text) = m.run_root(&["remove", "work", "--purge"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("delete it in the network's dashboard"),
            "{text}"
        );
    }

    #[test]
    fn uninstall_leaves_an_adopted_daemon_alone() {
        let m = Machine::new();
        m.set_default_daemon(true);
        assert_eq!(m.run_root(&["adopt", "home"]).0, 0);
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_root(&["uninstall", "--purge"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("forgot 'home'"), "{text}");
        assert!(m.unit_active("netbird.service"));
        assert!(m.exists("/var/lib/netbird/default.json"));
        assert_eq!(
            m.netbird_calls_args("deregister").len(),
            1,
            "only work's peer"
        );
    }

    #[test]
    fn remove_needs_root() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_user(&["remove", "work", "--purge"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("sudo multibird remove work --purge"),
            "{text}"
        );
    }

    #[test]
    fn uninstall_removes_everything() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_root(&["uninstall", "--purge"]);
        assert_eq!(code, 0, "{text}");
        assert!(!m.exists("/etc/multibird"));
        assert!(!m.exists("/var/lib/multibird"));
        assert!(!m.exists("/etc/systemd/system/multibird-work.service"));
    }
}
