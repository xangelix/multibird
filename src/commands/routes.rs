//! `routes`: NetBird's client routes for exactly one network, or for none.
//!
//! Every NetBird daemon uses the one kernel routing table 7120 and rule priorities 105 and
//! 110, and a daemon with client routes flushes the whole table when it starts and stops
//! (NetBird 0.85.0, `client/internal/routemanager/manager.go:244-260,338-343`). Two such
//! daemons wipe each other's routes, so at most one network may have them.

use crate::cli::RoutesArgs;
use crate::error::{Error, Result};
use crate::lock;
use crate::names::TOOL;
use crate::netbird;
use crate::registry::{self, Network};
use crate::system::Sys;
use crate::systemd;

use super::{Out, bring_up};

/// `multibird routes`.
pub(crate) fn run(sys: &Sys, a: &RoutesArgs, out: &mut Out<'_>) -> Result<u8> {
    let target = if a.none { None } else { a.name.clone() };
    sys.require_root(&match &target {
        Some(n) => format!("routes {n}"),
        None => "routes --none".to_owned(),
    })?;
    let _lock = lock::take(sys)?;
    if let Some(t) = &target {
        registry::get(sys, t)?;
    }
    let mut nets = registry::list(sys)?;
    // The ones losing routes go first, so two networks never hold them at once.
    nets.sort_by_key(|n| Some(&n.name) == target.as_ref());
    for mut net in nets {
        let want = Some(&net.name) == target.as_ref();
        let has = netbird::read_config(sys, &net.config_file())?
            .map_or(net.routes, |c| !c.client_routes_off);
        if has == want && net.routes == want {
            out.ok(format_args!(
                "'{}': client routes {} (unchanged)",
                net.name,
                on_off(want)
            ));
            continue;
        }
        net.routes = want;
        apply(sys, &net, out)?;
        registry::save(sys, &net)?;
    }
    if target.is_none() {
        out.line("No network has client routes now: peer connections and DNS work; network routes and exit nodes don't.");
    }
    Ok(0)
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

/// Brings the setting into the daemon: `down`, then `up` with it (`up` alone answers
/// "Already connected" without sending settings).
fn apply(sys: &Sys, net: &Network, out: &mut Out<'_>) -> Result<()> {
    let running = systemd::state(sys, &net.unit).is_ok_and(|s| s.running());
    let connected = running && netbird::status(sys, net).is_ok_and(|s| s.connected());
    if !connected {
        if net.is_managed() {
            // The daemon reads its config when it starts: the setting goes there, and a
            // running daemon restarts to take it, so it can't reconnect with the old one.
            netbird::set_config_flag(sys, &net.config_file(), "DisableClientRoutes", !net.routes)?;
            if running {
                systemd::ctl(sys, &["try-restart"], &[&net.unit])?;
            }
            out.ok(format_args!(
                "'{}': client routes {} (it isn't connected; its config has the setting)",
                net.name,
                on_off(net.routes)
            ));
            return Ok(());
        }
        return Err(Error::new(format!(
            "'{}' isn't connected, and {TOOL} can only change an adopted daemon's routes while it is",
            net.name
        ))
        .fix(format!("Connect it first ({TOOL} login {}), then run this again", net.name)));
    }
    let down = sys.run(&netbird::command(sys, net, &["down"])?)?;
    if !down.success() {
        return Err(Error::new(format!(
            "'{}' didn't go down: {}",
            net.name,
            down.reason()
        )));
    }
    let mut args = vec!["up".to_owned()];
    if net.is_managed() {
        args.extend(netbird::setting_flags(net));
    } else {
        args.push(format!("--disable-client-routes={}", !net.routes));
    }
    bring_up(sys, net, args)?;
    out.ok(format_args!(
        "'{}': client routes {}",
        net.name,
        on_off(net.routes)
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    #[test]
    fn routes_move_to_exactly_one_network() {
        let m = Machine::new();
        m.set_default_daemon(true);
        assert_eq!(m.run_root(&["adopt", "home"]).0, 0);
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.set_address(
            "unix:///run/multibird/work/daemon.sock",
            "100.70.0.2/16",
            "laptop.work.internal",
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        m.clear_calls();
        let (code, text) = m.run_root(&["routes", "work"]);
        assert_eq!(code, 0, "{text}");
        let ups = m.netbird_calls_args("up");
        assert_eq!(ups.len(), 2, "{ups:?}");
        assert!(
            ups[0].contains(&"--daemon-addr".to_owned())
                && ups[0].contains(&"unix:///var/run/netbird.sock".to_owned())
        );
        assert!(
            ups[0].contains(&"--disable-client-routes=true".to_owned()),
            "home loses them first"
        );
        assert!(
            ups[1].contains(&"--disable-client-routes=false".to_owned()),
            "then work gets them"
        );
        assert!(
            m.read("/etc/multibird/networks/work.json")
                .contains("\"routes\": true")
        );
        assert!(
            m.read("/etc/multibird/networks/home.json")
                .contains("\"routes\": false")
        );
        let (code, text) = m.run_root(&["routes", "--none"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            m.read("/etc/multibird/networks/work.json")
                .contains("\"routes\": false")
        );
    }

    #[test]
    fn a_disconnected_network_gets_the_setting_in_its_config() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_root(&["routes", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("its config has the setting"), "{text}");
        let c: serde_json::Value =
            serde_json::from_str(&m.read("/var/lib/multibird/work/default.json")).unwrap();
        assert_eq!(c["DisableClientRoutes"], false);
        assert!(
            m.calls()
                .iter()
                .any(|c| c == "systemctl try-restart -- multibird-work.service")
        );
    }

    #[test]
    fn an_unknown_network_is_refused() {
        let m = Machine::new();
        let (code, text) = m.run_root(&["routes", "nope"]);
        assert_eq!(code, 1);
        assert!(text.contains("there is no network 'nope'"), "{text}");
    }
}
