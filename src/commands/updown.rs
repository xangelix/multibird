//! `up`, `down`, `tray` and `netbird`.

use crate::cli::{DownArgs, NameAndOverlap};
use crate::error::{Error, Result};
use crate::names::TOOL;
use crate::netbird;
use crate::registry;
use crate::system::{Cmd, Stdin, Sys};
use crate::systemd;

use super::{Out, bring_up, check_clashes, ensure_running};

/// `multibird up`.
pub(crate) fn up(sys: &Sys, a: &NameAndOverlap, out: &mut Out<'_>) -> Result<u8> {
    let net = registry::get(sys, &a.name)?;
    if sys.is_root() && systemd::state(sys, &net.unit)?.file_state == "disabled" {
        systemd::ctl(sys, &["enable"], &[&net.unit])?;
        out.ok(format_args!("{} starts at boot again", net.unit));
    }
    ensure_running(sys, &net, out)?;
    let st = netbird::status(sys, &net)?;
    if st.needs_login() {
        return Err(
            Error::new(format!("'{}' needs a login first ({})", net.name, st.state))
                .fix(format!("Log it in: {TOOL} login {}", net.name)),
        );
    }
    let st = if st.connected() {
        st
    } else {
        let mut args = vec!["up".to_owned()];
        args.extend(netbird::setting_flags(&net));
        bring_up(sys, &net, args)?
    };
    check_clashes(sys, &net, &st, a.allow_overlap, out)?;
    out.ok(format_args!(
        "'{}' is connected as {} ({})",
        net.name, st.fqdn, st.netbird_ip
    ));
    Ok(0)
}

/// `multibird down`.
pub(crate) fn down(sys: &Sys, a: &DownArgs, out: &mut Out<'_>) -> Result<u8> {
    let net = registry::get(sys, &a.name)?;
    if a.stop {
        sys.require_root(&format!("down {} --stop", net.name))?;
    }
    let st = systemd::state(sys, &net.unit)?;
    if st.running() {
        let o = sys.run(&netbird::command(sys, &net, &["down"])?)?;
        if !o.success() {
            return Err(Error::new(format!(
                "'{}' didn't go down: {}",
                net.name,
                o.reason()
            )));
        }
        out.ok(format_args!("'{}' is disconnected", net.name));
    }
    if a.stop {
        systemd::ctl(sys, &["disable", "--now"], &[&net.unit])?;
        out.ok(format_args!(
            "stopped {} until '{TOOL} up {}'",
            net.unit, net.name
        ));
    } else if st.running() {
        out.more(format_args!(
            "It reconnects at the next boot, or with '{TOOL} up {}'; '--stop' keeps it off.",
            net.name
        ));
    } else {
        out.ok(format_args!("'{}' isn't running", net.name));
    }
    Ok(0)
}

/// `multibird tray`.
pub(crate) fn tray(sys: &Sys, name: &str, out: &mut Out<'_>) -> Result<u8> {
    let net = registry::get(sys, name)?;
    if sys.is_root() {
        return Err(
            Error::new("the tray app runs in your desktop session, not as root")
                .fix(format!("Run it as yourself: {TOOL} tray {name}")),
        );
    }
    let ui = sys.find_program("netbird-ui").ok_or_else(|| {
        Error::new("NetBird's tray app isn't installed: there is no 'netbird-ui' on the PATH")
            .fix("Install it (Arch: the netbird-ui package)")
    })?;
    // NetBird 0.85's tray allows one copy per desktop session (the D-Bus name
    // io.netbird.ui.SingleInstance); a second one hands over to the first and exits.
    let running = sys
        .run(&Cmd::new(
            "busctl",
            ["--user", "status", "io.netbird.ui.SingleInstance"],
        ))
        .is_ok_and(|o| o.success());
    if running {
        return Err(Error::new(
            "a NetBird tray already runs in this desktop session, and NetBird's tray allows only one",
        )
        .fix("Quit it (its menu > Quit), then run this again to show this network instead")
        .fix("One tray per network needs a change in NetBird itself"));
    }
    out.line(format_args!("Starting NetBird's tray for '{}'", net.name));
    let mut cmd = Cmd::new(&ui, ["--daemon-addr".to_owned(), net.daemon_addr.clone()]);
    // The tray keeps the same per-user login hints as the netbird command: the network's
    // own directory, or the tray would bring the double login back.
    let dir = netbird::cli_dir(sys, &net)?;
    sys.create_dir(&dir, 0o700)?;
    cmd.env = Some(netbird::child_env(sys, &dir));
    cmd.interactive = true;
    cmd.timeout = None;
    let o = sys.run(&cmd)?;
    Ok(exit_code(o.code))
}

/// `multibird netbird`.
pub(crate) fn passthrough(sys: &Sys, name: &str, args: &[String]) -> Result<u8> {
    let net = registry::get(sys, name)?;
    let mut cmd = netbird::command(sys, &net, args)?;
    cmd.interactive = true;
    cmd.stdin = Stdin::Inherit;
    cmd.timeout = None;
    let o = sys.run(&cmd)?;
    Ok(exit_code(o.code))
}

fn exit_code(code: Option<i32>) -> u8 {
    code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    fn logged_in() -> Machine {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        m
    }

    #[test]
    fn down_then_up() {
        let m = logged_in();
        let (code, text) = m.run_user(&["down", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("reconnects at the next boot"), "{text}");
        let (code, text) = m.run_user(&["up", "work"]);
        assert_eq!(code, 0, "{text}");
        let up = m.netbird_calls_args("up");
        let last = up.last().unwrap();
        assert!(last.contains(&"--no-browser".to_owned()));
    }

    #[test]
    fn up_never_prompts_for_a_login() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        let (code, text) = m.run_user(&["up", "work"]);
        assert_eq!(code, 1);
        assert!(text.contains("multibird login work"), "{text}");
        assert_eq!(m.netbird_calls("up"), 0);
    }

    #[test]
    fn down_stop_needs_root_and_up_brings_it_back() {
        let m = logged_in();
        let (code, text) = m.run_user(&["down", "work", "--stop"]);
        assert_eq!(code, 1);
        assert!(text.contains("sudo multibird down work --stop"), "{text}");
        let (code, text) = m.run_root(&["down", "work", "--stop"]);
        assert_eq!(code, 0, "{text}");
        assert!(!m.unit_active("multibird-work.service"));
        let (code, text) = m.run_root(&["up", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(m.unit_active("multibird-work.service"));
        assert!(text.contains("starts at boot again"), "{text}");
    }

    #[test]
    fn up_stops_at_a_login_prompt_and_says_so() {
        let m = logged_in();
        assert_eq!(m.run_user(&["down", "work"]).0, 0);
        m.expire_session("unix:///run/multibird/work/daemon.sock");
        let (code, text) = m.run_user(&["up", "work"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("needs a login first: its session ended"),
            "{text}"
        );
        assert!(text.contains("multibird login work"), "{text}");
        let up = m.netbird_call("up").unwrap();
        assert_eq!(up.stop_when.as_deref(), Some("use this url to log in"));
        let (code, text) = m.run_user(&["login", "work"]);
        assert_eq!(code, 0, "{text}");
    }

    #[test]
    fn down_on_a_stopped_daemon_says_so() {
        let m = logged_in();
        m.stop_unit("multibird-work.service");
        let (code, text) = m.run_user(&["down", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("'work' isn't running"), "{text}");
        assert_eq!(m.netbird_calls("down"), 0);
    }

    #[test]
    fn passthrough_targets_the_network() {
        let m = logged_in();
        let (code, _) = m.run_user(&["netbird", "work", "--", "status", "-d"]);
        assert_eq!(code, 0);
        let c = m.netbird_call("status").unwrap();
        assert_eq!(
            c.args,
            [
                "--daemon-addr",
                "unix:///run/multibird/work/daemon.sock",
                "status",
                "-d"
            ]
        );
    }

    #[test]
    fn the_tray_refuses_a_second_copy() {
        let m = logged_in();
        m.set_tray_running(true);
        let (code, text) = m.run_user(&["tray", "work"]);
        assert_eq!(code, 1);
        assert!(text.contains("allows only one"), "{text}");
        m.set_tray_running(false);
        let (code, _) = m.run_user(&["tray", "work"]);
        assert_eq!(code, 0);
        let ui = m
            .calls_raw()
            .into_iter()
            .find(|c| c.program.ends_with("/netbird-ui"))
            .unwrap();
        assert_eq!(
            ui.args,
            ["--daemon-addr", "unix:///run/multibird/work/daemon.sock"]
        );
        let env = ui.env.unwrap();
        assert!(
            env.iter()
                .any(|(k, v)| k == "XDG_CONFIG_HOME"
                    && v == "/home/alice/.local/state/multibird/work")
        );
    }
}
